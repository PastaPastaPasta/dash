// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <tvrf/tvrf.h>

#include <crypto/sha512.h>
#include <hash.h>
#include <random.h>
#include <support/cleanse.h>

#include <algorithm>
#include <cassert>
#include <cstring>
#include <limits>
#include <string_view>

namespace tvrf {
namespace {
constexpr std::string_view DST_HASH_TO_CURVE{"DASH-TVRF-V01-CS01-with-P384_XMD:SHA-384_SSWU_RO_"};
constexpr std::string_view DST_NONCE{"DASH-TVRF-V01-nonce"};
constexpr std::string_view TAG_CHALLENGE{"DASH-TVRF-V01-challenge"};

//! A MessageContext builds its table of multiples of H once it has been used this often.
constexpr unsigned TABLE_AFTER_USES{3};

using PointBytes = std::array<uint8_t, p384::POINT_SIZE>;

/** c = SHA-384(len(tag) || tag || G || H || Y || sigma || R1 || R2), truncated to 16 bytes. */
Challenge ComputeChallenge(const PointBytes& h, const Point& pk_share, const Point& sigma, const Point& r1, const Point& r2)
{
    const uint8_t tag_len{static_cast<uint8_t>(TAG_CHALLENGE.size())};
    CSHA384 hasher;
    hasher.Write(&tag_len, 1).Write(UCharCast(TAG_CHALLENGE.data()), TAG_CHALLENGE.size());
    static const PointBytes generator{Point::Generator().ToCompressed()};
    for (const PointBytes& bytes : {generator, h, pk_share.ToCompressed(), sigma.ToCompressed(), r1.ToCompressed(),
                                    r2.ToCompressed()}) {
        hasher.Write(bytes.data(), bytes.size());
    }
    uint8_t digest[CSHA384::OUTPUT_SIZE];
    hasher.Finalize(digest);
    Challenge c;
    std::memcpy(c.data(), digest, c.size());
    return c;
}

Scalar ChallengeToScalar(const Challenge& c)
{
    std::array<uint8_t, p384::SCALAR_SIZE> bytes{};
    std::memcpy(bytes.data() + bytes.size() - c.size(), c.data(), c.size());
    return *Scalar::FromBytes(bytes);
}

} // namespace

namespace detail {
Scalar DeriveNonce(const Scalar& sk_share, const Point& pk_share, const PointBytes& h, const std::array<uint8_t, 32>& randomness)
{
    std::array<uint8_t, p384::SCALAR_SIZE + 32 + 2 * p384::POINT_SIZE + 1> input;
    std::array<uint8_t, p384::WIDE_SIZE> wide;
    const auto sk_bytes{sk_share.ToBytes()};
    const auto pk_bytes{pk_share.ToCompressed()};
    auto out{input.begin()};
    out = std::copy(sk_bytes.begin(), sk_bytes.end(), out);
    out = std::copy(randomness.begin(), randomness.end(), out);
    out = std::copy(pk_bytes.begin(), pk_bytes.end(), out);
    out = std::copy(h.begin(), h.end(), out);
    Scalar k;
    // The last byte counts the attempts: a zero nonce has probability 2^-384
    for (uint8_t attempt{0};; ++attempt) {
        *out = attempt;
        p384::ExpandMessageXmdSha384(input, MakeUCharSpan(DST_NONCE), wide);
        k = Scalar::FromWideBytes(wide);
        if (!k.IsZero()) break;
    }
    memory_cleanse(input.data(), input.size());
    memory_cleanse(wide.data(), wide.size());
    return k;
}
} // namespace detail

namespace {
/** k * p for a small public k by double-and-add. Variable time. */
Point MulSmallVartime(const Point& p, uint32_t k)
{
    Point acc;
    for (int bit{31}; bit >= 0; --bit) {
        if (!acc.IsIdentity()) acc = acc.Double();
        if ((k >> bit) & 1) acc = acc + p;
    }
    return acc;
}

/** Multiplies small integers into a scalar, grouping them into 64-bit products first. */
class SmallProduct
{
    Scalar m_product{1};
    uint64_t m_pending{1};

public:
    void Mul(uint32_t factor)
    {
        if (m_pending > std::numeric_limits<uint64_t>::max() / factor) {
            m_product = m_product * Scalar{m_pending};
            m_pending = 1;
        }
        m_pending *= factor;
    }
    Scalar Get() const { return m_product * Scalar{m_pending}; }
};
} // namespace

Point HashToGroup(const uint256& msg)
{
    return p384::HashToCurve(MakeUCharSpan(msg), MakeUCharSpan(DST_HASH_TO_CURVE));
}

MessageContext::MessageContext(const uint256& msg) : m_h{HashToGroup(msg)}, m_h_bytes{m_h.ToCompressed()} {}

Point MessageContext::MulHVartime(const Scalar& z) const
{
    if (!m_table) {
        if (++m_uses < TABLE_AFTER_USES) return p384::MultiMulVartime({&z, 1}, {&m_h, 1});
        m_table.emplace(m_h);
    }
    return m_table->MulVartime(z);
}

PartialEval Evaluate(const Scalar& sk_share, const Point& pk_share, const MessageContext& ctx)
{
    PartialEval out;
    out.sigma = ctx.H().Mul(sk_share);
    std::array<uint8_t, 32> randomness;
    GetStrongRandBytes(randomness);
    const Scalar k{detail::DeriveNonce(sk_share, pk_share, ctx.HBytes(), randomness)};
    memory_cleanse(randomness.data(), randomness.size());
    const Point r1{Point::MulGen(k)};
    const Point r2{ctx.H().Mul(k)};
    out.c = ComputeChallenge(ctx.HBytes(), pk_share, out.sigma, r1, r2);
    out.z = k + ChallengeToScalar(out.c) * sk_share;
    return out;
}

bool VerifyPartial(const Point& pk_share, const MessageContext& ctx, const PartialEval& eval)
{
    if (pk_share.IsIdentity() || eval.sigma.IsIdentity()) return false;
    // R1 = z*G - c*Y and R2 = z*H - c*sigma reproduce the prover's commitments exactly when
    // z = k + c*x for the same x in Y = x*G and sigma = x*H.
    const Scalar c{ChallengeToScalar(eval.c)};
    const Point r1{p384::FixedBaseTable::Generator().MulVartime(eval.z) - p384::MultiMulVartime({&c, 1}, {&pk_share, 1})};
    const Point r2{ctx.MulHVartime(eval.z) - p384::MultiMulVartime({&c, 1}, {&eval.sigma, 1})};
    if (r1.IsIdentity() || r2.IsIdentity()) return false;
    return ComputeChallenge(ctx.HBytes(), pk_share, eval.sigma, r1, r2) == eval.c;
}

size_t Certificate::CountSigners() const { return static_cast<size_t>(std::count(signers.begin(), signers.end(), true)); }

std::vector<uint16_t> Certificate::SignerIndexes() const
{
    std::vector<uint16_t> indexes;
    indexes.reserve(evals.size());
    for (size_t i{0}; i < signers.size(); ++i) {
        if (signers[i]) indexes.push_back(static_cast<uint16_t>(i));
    }
    return indexes;
}

size_t CertificateSize(size_t members, size_t threshold)
{
    return GetSizeOfCompactSize(members) + (members + 7) / 8 + threshold * PartialEval::SIZE;
}

QuorumKey::QuorumKey(std::vector<Point> vvec, size_t members) :
    m_vvec{std::move(vvec)},
    m_members{members},
    m_id{(HashWriter{} << HashVerificationVector(m_vvec) << uint64_t{m_members}).GetHash()},
    m_shares(members)
{
    assert(!m_vvec.empty() && m_members <= MAX_MEMBERS);
}

Point QuorumKey::PublicShare(size_t index) const
{
    assert(index < m_members);
    LOCK(m_mutex);
    auto& share{m_shares[index]};
    if (!share) share = EvalVerificationVector(m_vvec, index);
    return *share;
}

bool VerifyCertificate(const QuorumKey& key, const uint256& msg, const Certificate& cert)
{
    if (cert.signers.size() != key.Members()) return false;
    if (cert.evals.size() != key.Threshold() || cert.CountSigners() != cert.evals.size()) return false;
    const MessageContext ctx{msg};
    const auto indexes{cert.SignerIndexes()};
    for (size_t i{0}; i < indexes.size(); ++i) {
        if (!VerifyPartial(key.PublicShare(indexes[i]), ctx, cert.evals[i])) return false;
    }
    return true;
}

std::vector<Scalar> LagrangeCoefficientsAtZero(Span<const uint16_t> indexes)
{
    // lambda_i = prod_{j != i} x_j / (x_j - x_i) with x = index + 1
    //          = (prod_j x_j) / (x_i * prod_{j != i} (x_j - x_i)).
    SmallProduct numerator;
    for (const uint16_t index : indexes) numerator.Mul(uint32_t{index} + 1);
    const Scalar total{numerator.Get()};

    std::vector<Scalar> denominators;
    std::vector<bool> negative;
    denominators.reserve(indexes.size());
    negative.reserve(indexes.size());
    for (const uint16_t i : indexes) {
        SmallProduct denominator;
        denominator.Mul(uint32_t{i} + 1);
        bool is_negative{false};
        for (const uint16_t j : indexes) {
            if (j == i) continue;
            denominator.Mul(j > i ? uint32_t{j} - i : uint32_t{i} - j);
            if (j < i) is_negative = !is_negative;
        }
        denominators.push_back(denominator.Get());
        negative.push_back(is_negative);
    }
    p384::BatchInvert(denominators);

    std::vector<Scalar> coefficients;
    coefficients.reserve(indexes.size());
    for (size_t i{0}; i < indexes.size(); ++i) {
        const Scalar value{total * denominators[i]};
        coefficients.push_back(negative[i] ? value.Negate() : value);
    }
    return coefficients;
}

std::optional<Point> Combine(const Certificate& cert)
{
    if (cert.evals.empty() || cert.CountSigners() != cert.evals.size()) return std::nullopt;
    const auto indexes{cert.SignerIndexes()};
    const auto coefficients{LagrangeCoefficientsAtZero(indexes)};
    std::vector<Point> points;
    points.reserve(cert.evals.size());
    for (const auto& eval : cert.evals) points.push_back(eval.sigma);
    return p384::MultiMulVartime(coefficients, points);
}

std::optional<Certificate> BuildCertificate(size_t members, size_t threshold,
                                            const std::vector<std::pair<uint16_t, PartialEval>>& evals)
{
    if (members > MAX_MEMBERS || threshold == 0 || threshold > members) return std::nullopt;
    Certificate cert;
    cert.signers.assign(members, false);
    std::vector<const PartialEval*> by_member(members, nullptr);
    for (const auto& [index, eval] : evals) {
        if (index >= members || by_member[index] != nullptr) return std::nullopt;
        by_member[index] = &eval;
    }
    for (size_t i{0}; i < members && cert.evals.size() < threshold; ++i) {
        if (by_member[i] == nullptr) continue;
        cert.signers[i] = true;
        cert.evals.push_back(*by_member[i]);
    }
    if (cert.evals.size() != threshold) return std::nullopt;
    return cert;
}

Scalar RandomScalar()
{
    std::array<uint8_t, p384::WIDE_SIZE> wide;
    Scalar k;
    do {
        // The strong generator gives at most 32 bytes per call.
        for (size_t pos{0}; pos < wide.size(); pos += 32) {
            GetStrongRandBytes(Span{wide}.subspan(pos, std::min<size_t>(32, wide.size() - pos)));
        }
        k = Scalar::FromWideBytes(wide);
    } while (k.IsZero());
    memory_cleanse(wide.data(), wide.size());
    return k;
}

Dealing Deal(size_t threshold, size_t members)
{
    assert(threshold >= 1 && threshold <= members && members <= MAX_MEMBERS);
    std::vector<Scalar> coefficients;
    coefficients.reserve(threshold);
    Dealing out;
    out.vvec.reserve(threshold);
    for (size_t k{0}; k < threshold; ++k) {
        coefficients.push_back(RandomScalar());
        out.vvec.push_back(Point::MulGen(coefficients.back()));
    }
    out.secret = coefficients.front();
    out.shares.reserve(members);
    for (size_t index{0}; index < members; ++index) {
        // Horner's rule at x = index + 1.
        const Scalar x{index + 1};
        Scalar share{coefficients.back()};
        for (size_t k{threshold - 1}; k-- > 0;) share = share * x + coefficients[k];
        out.shares.push_back(share);
    }
    return out;
}

Point EvalVerificationVector(Span<const Point> vvec, size_t index)
{
    assert(!vvec.empty() && index < MAX_MEMBERS);
    const uint32_t x{static_cast<uint32_t>(index) + 1};
    Point acc{vvec.back()};
    for (size_t k{vvec.size() - 1}; k-- > 0;) acc = MulSmallVartime(acc, x) + vvec[k];
    return acc;
}

bool VerifyShare(Span<const Point> vvec, size_t index, const Scalar& share)
{
    if (vvec.empty() || index >= MAX_MEMBERS || share.IsZero()) return false;
    return Point::MulGen(share) == EvalVerificationVector(vvec, index);
}

std::vector<Point> AggregateVerificationVectors(Span<const std::vector<Point>> vvecs)
{
    if (vvecs.empty()) return {};
    std::vector<Point> sum{vvecs.front()};
    for (const auto& vvec : vvecs.subspan(1)) {
        if (vvec.size() != sum.size()) return {};
        for (size_t k{0}; k < sum.size(); ++k) sum[k] = sum[k] + vvec[k];
    }
    return sum;
}

uint256 HashVerificationVector(Span<const Point> vvec)
{
    HashWriter hw{};
    WriteCompactSize(hw, vvec.size());
    for (const Point& point : vvec) hw << point;
    return hw.GetHash();
}

} // namespace tvrf

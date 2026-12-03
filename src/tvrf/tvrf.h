// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TVRF_TVRF_H
#define BITCOIN_TVRF_TVRF_H

#include <p384/p384.h>

#include <serialize.h>
#include <span.h>
#include <sync.h>
#include <uint256.h>

#include <array>
#include <cstdint>
#include <ios>
#include <optional>
#include <string>
#include <vector>

/**
 * A pairing-free threshold verifiable random function on NIST P-384.
 *
 * This is the DDH-based distributed VRF of Galindo, Liu, Ordean and Wong (IACR ePrint
 * 2020/096, section 4.1), with the group fixed to P-384 and the encodings below.
 *
 * A quorum holds a secret x, shared with a polynomial f of degree threshold - 1 so that
 * member i (0-based) holds x_i = f(i + 1) and x = f(0). Public are the verification vector
 * V_k = a_k * G of the coefficients of f, from which anyone derives the public share
 * Y_i = x_i * G = sum_k (i + 1)^k * V_k, and the quorum key Y = V_0.
 *
 * For a 32-byte message m, H = hash_to_curve(m). Member i publishes a partial evaluation
 * sigma_i = x_i * H with a Chaum-Pedersen proof that log_G(Y_i) = log_H(sigma_i). Any
 * `threshold` valid partial evaluations form a certificate. They interpolate to
 * sigma = x * H, which is the same point whichever members contributed.
 */
namespace tvrf {

using p384::Point;
using p384::Scalar;

//! Bytes of the truncated Fiat-Shamir challenge. See the DIP for why 128 bits are enough.
inline constexpr size_t CHALLENGE_SIZE{16};
//! Upper bound on the members of one quorum, equal to Consensus::MAX_LLMQ_SIZE.
inline constexpr size_t MAX_MEMBERS{400};

using Challenge = std::array<uint8_t, CHALLENGE_SIZE>;

/** One member's evaluation of the VRF on a message, with the proof that it used its key share. */
struct PartialEval {
    static constexpr size_t SIZE{p384::POINT_SIZE + CHALLENGE_SIZE + p384::SCALAR_SIZE};

    Point sigma;
    Challenge c{};
    Scalar z;

    SERIALIZE_METHODS(PartialEval, obj) { READWRITE(obj.sigma, Span{obj.c}, obj.z); }

    friend bool operator==(const PartialEval& a, const PartialEval& b)
    {
        return a.sigma == b.sigma && a.c == b.c && a.z == b.z;
    }
};

/** Maps a 32-byte message to the point every member multiplies by its key share. */
Point HashToGroup(const uint256& msg);

/**
 * Per-message state for producing or checking several partial evaluations of one message:
 * H, its encoding, and a table that makes multiplications of H cheap, built once the context
 * has been used a few times. Not thread safe.
 */
class MessageContext
{
    Point m_h;
    std::array<uint8_t, p384::POINT_SIZE> m_h_bytes;
    mutable std::optional<p384::FixedBaseTable> m_table;
    mutable unsigned m_uses{0};

public:
    explicit MessageContext(const uint256& msg);
    const Point& H() const { return m_h; }
    const std::array<uint8_t, p384::POINT_SIZE>& HBytes() const { return m_h_bytes; }
    /** z * H for a public z. Builds the table on first use. */
    Point MulHVartime(const Scalar& z) const;
};

/** Evaluate with key share `sk_share`. `pk_share` must be sk_share * G. Constant time in the key share. */
PartialEval Evaluate(const Scalar& sk_share, const Point& pk_share, const MessageContext& ctx);

namespace detail {
/**
 * The nonce of a partial evaluation's proof, from the key share, 32 bytes of randomness and
 * everything else the proof's challenge depends on (the public share and the message point).
 * A nonce therefore never meets two challenges, even if the randomness repeats, as it does
 * when a machine is restored from a snapshot: two proofs with one nonce and two challenges
 * would give the key share away.
 */
Scalar DeriveNonce(const Scalar& sk_share, const Point& pk_share, const std::array<uint8_t, p384::POINT_SIZE>& h,
                   const std::array<uint8_t, 32>& randomness);
} // namespace detail

/** Check one partial evaluation against the member's public share. */
[[nodiscard]] bool VerifyPartial(const Point& pk_share, const MessageContext& ctx, const PartialEval& eval);

/**
 * `threshold` partial evaluations of one message by distinct members of one quorum.
 *
 * Serialised as the signer bitset (compact size of the quorum, then ceil(size / 8) bytes,
 * least significant bit first, unused bits zero) followed by one 113-byte PartialEval per
 * set bit in ascending member order.
 */
class Certificate
{
public:
    std::vector<bool> signers;
    std::vector<PartialEval> evals;

    Certificate() = default;

    bool IsNull() const { return signers.empty() && evals.empty(); }
    size_t CountSigners() const;
    /** Member index of each evaluation, in order. */
    std::vector<uint16_t> SignerIndexes() const;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        WriteCompactSize(s, signers.size());
        std::vector<uint8_t> bytes((signers.size() + 7) / 8);
        for (size_t i{0}; i < signers.size(); ++i) {
            if (signers[i]) bytes[i / 8] |= uint8_t(1U << (i % 8));
        }
        s << Span{bytes};
        for (const auto& eval : evals) s << eval;
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        const uint64_t size{ReadCompactSize(s)};
        if (size > MAX_MEMBERS) throw std::ios_base::failure("tvrf certificate: signer set too large");
        std::vector<uint8_t> bytes((size + 7) / 8);
        s >> Span{bytes};
        signers.assign(size, false);
        size_t count{0};
        for (size_t i{0}; i < bytes.size() * 8; ++i) {
            if (!(bytes[i / 8] & (1U << (i % 8)))) continue;
            if (i >= size) throw std::ios_base::failure("tvrf certificate: bits set beyond the signer set");
            signers[i] = true;
            ++count;
        }
        evals.assign(count, PartialEval{});
        for (auto& eval : evals) s >> eval;
    }

    friend bool operator==(const Certificate& a, const Certificate& b)
    {
        return a.signers == b.signers && a.evals == b.evals;
    }
};

/** Serialised size of a certificate for a quorum of `members` with `threshold` signers. */
size_t CertificateSize(size_t members, size_t threshold);

/**
 * Public data of one quorum, as needed to check certificates: the verification vector and
 * the public shares derived from it, which are computed on first use and kept.
 */
class QuorumKey
{
    const std::vector<Point> m_vvec;
    const size_t m_members;
    const uint256 m_id;
    mutable Mutex m_mutex;
    mutable std::vector<std::optional<Point>> m_shares GUARDED_BY(m_mutex);

public:
    /** `vvec` must not be empty and `members` must be at most MAX_MEMBERS. */
    QuorumKey(std::vector<Point> vvec, size_t members);

    size_t Threshold() const { return m_vvec.size(); }
    size_t Members() const { return m_members; }
    const std::vector<Point>& VerificationVector() const { return m_vvec; }
    /** The quorum public key V_0. */
    const Point& PublicKey() const { return m_vvec.front(); }
    /** A hash of the verification vector and the member count, which fix every public share. */
    const uint256& Id() const { return m_id; }
    /** Y_i for member `index`, which must be below Members(). */
    Point PublicShare(size_t index) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
};

/**
 * Check a certificate: the signer set has the quorum's size, exactly `threshold` members
 * signed, and every partial evaluation verifies.
 */
[[nodiscard]] bool VerifyCertificate(const QuorumKey& key, const uint256& msg, const Certificate& cert);

/**
 * The VRF value sigma = x * H that the evaluations of a certificate interpolate to.
 * The certificate must have passed VerifyCertificate. Returns nothing if it has no signers.
 */
std::optional<Point> Combine(const Certificate& cert);

/** Build a certificate from verified partial evaluations, given as (member index, evaluation). */
std::optional<Certificate> BuildCertificate(size_t members, size_t threshold,
                                            const std::vector<std::pair<uint16_t, PartialEval>>& evals);

/** Lagrange coefficients at zero for the evaluation points index + 1. The indexes must be distinct. */
std::vector<Scalar> LagrangeCoefficientsAtZero(Span<const uint16_t> indexes);

// ---------------------------------------------------------------------------------------
// Distributed key generation: Feldman verifiable secret sharing over P-384.
// ---------------------------------------------------------------------------------------

/** A random scalar that is not zero, from the strong system random number generator. */
Scalar RandomScalar();

/** One dealer's secret polynomial: its public coefficients and the share for each member. */
struct Dealing {
    std::vector<Point> vvec;
    std::vector<Scalar> shares;
    //! The constant term, kept only to prove knowledge of it.
    Scalar secret;
};

/** Deal a fresh random secret to `members` members with the given threshold. */
Dealing Deal(size_t threshold, size_t members);

/** Evaluate a verification vector at member `index`: sum_k (index + 1)^k * vvec[k]. */
Point EvalVerificationVector(Span<const Point> vvec, size_t index);

/** Check a dealt share: share * G equals the verification vector evaluated at the member. */
[[nodiscard]] bool VerifyShare(Span<const Point> vvec, size_t index, const Scalar& share);

/** Coefficient-wise sum of verification vectors of equal length. Empty if they are not. */
std::vector<Point> AggregateVerificationVectors(Span<const std::vector<Point>> vvecs);

/** Hash of a verification vector as committed to in DKG messages and final commitments. */
uint256 HashVerificationVector(Span<const Point> vvec);

} // namespace tvrf

#endif // BITCOIN_TVRF_TVRF_H

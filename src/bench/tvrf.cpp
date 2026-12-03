// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>

#include <crypto/sha512.h>
#include <p384/p384.h>
#include <random.h>
#include <streams.h>
#include <tvrf/opkey.h>
#include <tvrf/tvrf.h>

#include <algorithm>
#include <cassert>
#include <optional>
#include <string_view>
#include <vector>

// The P-384 threshold VRF next to the BLS benchmarks of bls.cpp. What compares with what:
//   TVRF_Evaluate                 BLS_Sign_Normal          one member signs
//   TVRF_VerifyPartial            BLS_Verify_Normal        one share is checked
//   TVRF_BuildCertificate_*       BLS_Recover_*            a threshold of shares becomes the quorum's signature
//   TVRF_VerifyCertificate_*      BLS_Verify_Normal        any node checks the quorum's signature
// The shapes are those of the mainnet quorum types: 45 of 60, 67 of 100 and 240 of 400.

namespace {
struct Quorum {
    tvrf::Dealing dealing;
    tvrf::QuorumKey key;
    uint256 msg{GetRandHash()};

    Quorum(size_t threshold, size_t members) : dealing{tvrf::Deal(threshold, members)}, key{dealing.vvec, members} {}

    std::vector<std::pair<uint16_t, tvrf::PartialEval>> Evaluations(size_t count) const
    {
        const tvrf::MessageContext ctx{msg};
        std::vector<std::pair<uint16_t, tvrf::PartialEval>> evals;
        for (size_t i{0}; i < count; ++i) {
            evals.emplace_back(static_cast<uint16_t>(i), tvrf::Evaluate(dealing.shares[i], key.PublicShare(i), ctx));
        }
        return evals;
    }

    tvrf::Certificate Certificate() const
    {
        return *tvrf::BuildCertificate(key.Members(), key.Threshold(), Evaluations(key.Threshold()));
    }
};

//! The sanity check runs every benchmark once: a small quorum is enough for it
Quorum MakeQuorum(const benchmark::Bench& bench, size_t threshold, size_t members)
{
    return bench.output() ? Quorum{threshold, members} : Quorum{2, 3};
}
} // namespace

static void P384_MulGen(benchmark::Bench& bench)
{
    const p384::Scalar k{tvrf::RandomScalar()};
    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(p384::Point::MulGen(k)); });
}

static void P384_Mul(benchmark::Bench& bench)
{
    const p384::Scalar k{tvrf::RandomScalar()};
    const p384::Point point{p384::Point::MulGen(tvrf::RandomScalar())};
    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(point.Mul(k)); });
}

static void P384_HashToCurve(benchmark::Bench& bench)
{
    const uint256 msg{GetRandHash()};
    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(tvrf::HashToGroup(msg)); });
}

static void P384_EcdsaSign(benchmark::Bench& bench)
{
    const p384::Scalar key{tvrf::RandomScalar()};
    const uint256 msg{GetRandHash()};
    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(tvrf::SignEcdsa(key, msg)); });
}

static void P384_EcdsaVerify(benchmark::Bench& bench)
{
    const p384::Scalar key{tvrf::RandomScalar()};
    const p384::Point pubkey{p384::Point::MulGen(key)};
    const uint256 msg{GetRandHash()};
    const tvrf::EcdsaSig sig{tvrf::SignEcdsa(key, msg)};
    bench.run([&] {
        const bool valid{tvrf::VerifyEcdsa(pubkey, msg, sig)};
        assert(valid);
    });
}

//! One member's partial evaluation of a new message, hash-to-curve included
static void TVRF_Evaluate(benchmark::Bench& bench)
{
    const Quorum quorum{2, 3};
    const p384::Point pk_share{quorum.key.PublicShare(0)};
    bench.run([&] {
        ankerl::nanobench::doNotOptimizeAway(tvrf::Evaluate(quorum.dealing.shares[0], pk_share, tvrf::MessageContext{quorum.msg}));
    });
}

//! The check of one member's partial evaluation of a new message, hash-to-curve included
static void TVRF_VerifyPartial(benchmark::Bench& bench)
{
    const Quorum quorum{2, 3};
    const p384::Point pk_share{quorum.key.PublicShare(0)};
    const tvrf::PartialEval eval{quorum.Evaluations(1).front().second};
    bench.run([&] {
        const bool valid{tvrf::VerifyPartial(pk_share, tvrf::MessageContext{quorum.msg}, eval)};
        assert(valid);
    });
}

static void TVRF_BuildCertificate(benchmark::Bench& bench, size_t threshold, size_t members)
{
    const Quorum quorum{MakeQuorum(bench, threshold, members)};
    const auto evals{quorum.Evaluations(quorum.key.Threshold())};
    bench.run([&] {
        ankerl::nanobench::doNotOptimizeAway(tvrf::BuildCertificate(quorum.key.Members(), quorum.key.Threshold(), evals));
    });
}

//! With the members' public shares already derived, as on a node that has seen the quorum before
static void TVRF_VerifyCertificate(benchmark::Bench& bench, size_t threshold, size_t members)
{
    const Quorum quorum{MakeQuorum(bench, threshold, members)};
    const tvrf::Certificate cert{quorum.Certificate()};
    bench.run([&] {
        const bool valid{tvrf::VerifyCertificate(quorum.key, quorum.msg, cert)};
        assert(valid);
    });
}

//! The public share of every member from the verification vector: done once per quorum and node
static void TVRF_PublicShares(benchmark::Bench& bench, size_t threshold, size_t members)
{
    const Quorum quorum{MakeQuorum(bench, threshold, members)};
    bench.run([&] {
        for (size_t i{0}; i < quorum.key.Members(); ++i) {
            ankerl::nanobench::doNotOptimizeAway(tvrf::EvalVerificationVector(quorum.dealing.vvec, i));
        }
    });
}

static void TVRF_Combine(benchmark::Bench& bench, size_t threshold, size_t members)
{
    const Quorum quorum{MakeQuorum(bench, threshold, members)};
    const tvrf::Certificate cert{quorum.Certificate()};
    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(tvrf::Combine(cert)); });
}

static void TVRF_DeserializeCertificate(benchmark::Bench& bench, size_t threshold, size_t members)
{
    const Quorum quorum{MakeQuorum(bench, threshold, members)};
    DataStream bytes{};
    bytes << quorum.Certificate();
    bench.run([&] {
        DataStream in{bytes};
        tvrf::Certificate cert;
        in >> cert;
    });
}

//! One DKG member's contribution: its polynomial, verification vector and a share for every member
static void TVRF_Deal(benchmark::Bench& bench, size_t threshold, size_t members)
{
    if (!bench.output()) threshold = 2, members = 3;
    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(tvrf::Deal(threshold, members)); });
}

//! What a DKG member does with each contribution it receives: the check of its share against the verification vector
static void TVRF_VerifyShare(benchmark::Bench& bench, size_t threshold, size_t members)
{
    const Quorum quorum{MakeQuorum(bench, threshold, members)};
    bench.run([&] {
        const bool valid{tvrf::VerifyShare(quorum.dealing.vvec, 1, quorum.dealing.shares[1])};
        assert(valid);
    });
}

namespace {
//! A DKG contribution of a P-384 quorum as it travels: what the dealer signed, and the two signatures
struct WireContribution {
    DataStream bytes{};
    p384::Scalar recipient_key;
    p384::Point recipient_pubkey;
    p384::Point sender_pubkey;
    uint256 context{GetRandHash()};
    uint256 sign_hash{GetRandHash()};
    static constexpr size_t RECIPIENT{1};

    WireContribution(size_t threshold, size_t members)
    {
        const tvrf::Dealing dealing{tvrf::Deal(threshold, members)};
        recipient_key = dealing.shares[0]; // any scalar serves as a key
        recipient_pubkey = p384::Point::MulGen(recipient_key);
        const p384::Scalar sender_key{dealing.shares[1]};
        sender_pubkey = p384::Point::MulGen(sender_key);
        const std::vector<std::optional<p384::Point>> recipients(members, recipient_pubkey);
        bytes << dealing.vvec << tvrf::SignEcdsa(dealing.secret, sign_hash)
              << tvrf::EncryptShares(recipients, dealing.shares, context) << tvrf::SignEcdsa(sender_key, sign_hash);
    }
};

struct DecodedContribution {
    std::vector<p384::Point> vvec;
    tvrf::EcdsaSig pop;
    tvrf::EncryptedShares shares;
    tvrf::EcdsaSig sig;
};

DecodedContribution Decode(const WireContribution& wire)
{
    DataStream in{wire.bytes};
    DecodedContribution decoded;
    in >> decoded.vvec >> decoded.pop >> decoded.shares >> decoded.sig;
    return decoded;
}
} // namespace

/**
 * What a contribution costs the node that receives it before it knows who sent it: reading
 * the message decompresses the points of the verification vector and the ephemeral key.
 */
static void TVRF_DKGDecodeContribution(benchmark::Bench& bench, size_t threshold, size_t members)
{
    if (!bench.output()) threshold = 2, members = 3;
    const WireContribution wire{threshold, members};
    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(Decode(wire)); });
}

/**
 * What a member does with each contribution it receives, from the bytes to an accepted share:
 * read it, check the dealer's signature and its proof of possession, decrypt the share meant
 * for this member and check it against the verification vector.
 */
static void TVRF_DKGReceiveContribution(benchmark::Bench& bench, size_t threshold, size_t members)
{
    if (!bench.output()) threshold = 2, members = 3;
    const WireContribution wire{threshold, members};
    bench.run([&] {
        const DecodedContribution decoded{Decode(wire)};
        bool valid{tvrf::VerifyEcdsa(wire.sender_pubkey, wire.sign_hash, decoded.sig) &&
                   tvrf::VerifyEcdsa(decoded.vvec[0], wire.sign_hash, decoded.pop)};
        const auto share{tvrf::DecryptShare(decoded.shares, WireContribution::RECIPIENT, wire.recipient_key,
                                            wire.recipient_pubkey, wire.context)};
        valid = valid && share && tvrf::VerifyShare(decoded.vvec, WireContribution::RECIPIENT, *share);
        assert(valid);
    });
}

/**
 * Not what the node does: the cost of checking a certificate in one batch if every partial
 * evaluation carried its commitments (R1, R2) in place of the challenge, which is 82 bytes
 * more per member. The equations z*G - c*Y - R1 = 0 and z*H - c*sigma - R2 = 0 of all members
 * are added up with random 128-bit weights into one multi-scalar multiplication.
 */
static void TVRF_VerifyCertificateBatchForm(benchmark::Bench& bench, size_t threshold, size_t members)
{
    const Quorum quorum{MakeQuorum(bench, threshold, members)};
    const tvrf::Certificate cert{quorum.Certificate()};
    const tvrf::MessageContext ctx{quorum.msg};
    const p384::Point generator{p384::Point::Generator()};
    const auto to_scalar = [](Span<const uint8_t> bytes) {
        std::array<uint8_t, p384::SCALAR_SIZE> wide{};
        std::copy(bytes.begin(), bytes.end(), wide.end() - bytes.size());
        return *p384::Scalar::FromBytes(wide);
    };
    const auto challenge = [&](const p384::Point& pk, const p384::Point& sigma, const p384::Point& r1, const p384::Point& r2) {
        static constexpr std::string_view TAG{"DASH-TVRF-V01-challenge"};
        const uint8_t tag_len{static_cast<uint8_t>(TAG.size())};
        CSHA384 hasher;
        hasher.Write(&tag_len, 1).Write(UCharCast(TAG.data()), TAG.size());
        hasher.Write(generator.ToCompressed().data(), p384::POINT_SIZE).Write(ctx.HBytes().data(), p384::POINT_SIZE);
        for (const p384::Point* point : {&pk, &sigma, &r1, &r2}) hasher.Write(point->ToCompressed().data(), p384::POINT_SIZE);
        std::array<uint8_t, CSHA384::OUTPUT_SIZE> out;
        hasher.Finalize(out.data());
        tvrf::Challenge c;
        std::copy_n(out.begin(), c.size(), c.begin());
        return c;
    };

    struct Entry {
        p384::Point pk, sigma, r1, r2;
        p384::Scalar z;
    };
    std::vector<Entry> entries;
    const auto indexes{cert.SignerIndexes()};
    for (size_t n{0}; n < indexes.size(); ++n) {
        const auto& eval{cert.evals[n]};
        const p384::Point pk{quorum.key.PublicShare(indexes[n])};
        const p384::Scalar minus_c{to_scalar(eval.c).Negate()};
        const std::array scalars{eval.z, minus_c};
        const p384::Point r1{p384::MultiMulVartime(scalars, std::array{generator, pk})};
        const p384::Point r2{p384::MultiMulVartime(scalars, std::array{ctx.H(), eval.sigma})};
        assert(challenge(pk, eval.sigma, r1, r2) == eval.c);
        entries.push_back({pk, eval.sigma, r1, r2, eval.z});
    }

    FastRandomContext rng;
    bench.run([&] {
        std::vector<p384::Scalar> scalars;
        std::vector<p384::Point> points;
        scalars.reserve(4 * entries.size() + 2);
        points.reserve(4 * entries.size() + 2);
        // The second equation gets its own weight, so that the two cannot cancel each other
        p384::Scalar sum_g, sum_h;
        for (const Entry& entry : entries) {
            const p384::Scalar c{to_scalar(challenge(entry.pk, entry.sigma, entry.r1, entry.r2))};
            const p384::Scalar weight_g{to_scalar(rng.randbytes(16))};
            const p384::Scalar weight_h{to_scalar(rng.randbytes(16))};
            sum_g = sum_g + weight_g * entry.z;
            sum_h = sum_h + weight_h * entry.z;
            scalars.push_back((weight_g * c).Negate());
            points.push_back(entry.pk);
            scalars.push_back(weight_g.Negate());
            points.push_back(entry.r1);
            scalars.push_back((weight_h * c).Negate());
            points.push_back(entry.sigma);
            scalars.push_back(weight_h.Negate());
            points.push_back(entry.r2);
        }
        scalars.push_back(sum_g);
        points.push_back(generator);
        scalars.push_back(sum_h);
        points.push_back(ctx.H());
        const bool valid{p384::MultiMulVartime(scalars, points).IsIdentity()};
        assert(valid);
    });
}

static void TVRF_BuildCertificate_45_60(benchmark::Bench& bench) { TVRF_BuildCertificate(bench, 45, 60); }
static void TVRF_BuildCertificate_67_100(benchmark::Bench& bench) { TVRF_BuildCertificate(bench, 67, 100); }
static void TVRF_BuildCertificate_240_400(benchmark::Bench& bench) { TVRF_BuildCertificate(bench, 240, 400); }
static void TVRF_VerifyCertificate_45_60(benchmark::Bench& bench) { TVRF_VerifyCertificate(bench, 45, 60); }
static void TVRF_VerifyCertificate_67_100(benchmark::Bench& bench) { TVRF_VerifyCertificate(bench, 67, 100); }
static void TVRF_VerifyCertificate_240_400(benchmark::Bench& bench) { TVRF_VerifyCertificate(bench, 240, 400); }
static void TVRF_VerifyCertificateBatchForm_45_60(benchmark::Bench& bench) { TVRF_VerifyCertificateBatchForm(bench, 45, 60); }
static void TVRF_VerifyCertificateBatchForm_67_100(benchmark::Bench& bench) { TVRF_VerifyCertificateBatchForm(bench, 67, 100); }
static void TVRF_VerifyCertificateBatchForm_240_400(benchmark::Bench& bench) { TVRF_VerifyCertificateBatchForm(bench, 240, 400); }
static void TVRF_PublicShares_45_60(benchmark::Bench& bench) { TVRF_PublicShares(bench, 45, 60); }
static void TVRF_PublicShares_67_100(benchmark::Bench& bench) { TVRF_PublicShares(bench, 67, 100); }
static void TVRF_PublicShares_240_400(benchmark::Bench& bench) { TVRF_PublicShares(bench, 240, 400); }
static void TVRF_Combine_45_60(benchmark::Bench& bench) { TVRF_Combine(bench, 45, 60); }
static void TVRF_Combine_67_100(benchmark::Bench& bench) { TVRF_Combine(bench, 67, 100); }
static void TVRF_Combine_240_400(benchmark::Bench& bench) { TVRF_Combine(bench, 240, 400); }
static void TVRF_DeserializeCertificate_45_60(benchmark::Bench& bench) { TVRF_DeserializeCertificate(bench, 45, 60); }
static void TVRF_DeserializeCertificate_240_400(benchmark::Bench& bench) { TVRF_DeserializeCertificate(bench, 240, 400); }
static void TVRF_Deal_45_60(benchmark::Bench& bench) { TVRF_Deal(bench, 45, 60); }
static void TVRF_Deal_240_400(benchmark::Bench& bench) { TVRF_Deal(bench, 240, 400); }
static void TVRF_VerifyShare_45_60(benchmark::Bench& bench) { TVRF_VerifyShare(bench, 45, 60); }
static void TVRF_VerifyShare_240_400(benchmark::Bench& bench) { TVRF_VerifyShare(bench, 240, 400); }
static void TVRF_DKGDecodeContribution_45_60(benchmark::Bench& bench) { TVRF_DKGDecodeContribution(bench, 45, 60); }
static void TVRF_DKGDecodeContribution_67_100(benchmark::Bench& bench) { TVRF_DKGDecodeContribution(bench, 67, 100); }
static void TVRF_DKGDecodeContribution_240_400(benchmark::Bench& bench) { TVRF_DKGDecodeContribution(bench, 240, 400); }
static void TVRF_DKGReceiveContribution_45_60(benchmark::Bench& bench) { TVRF_DKGReceiveContribution(bench, 45, 60); }
static void TVRF_DKGReceiveContribution_67_100(benchmark::Bench& bench) { TVRF_DKGReceiveContribution(bench, 67, 100); }
static void TVRF_DKGReceiveContribution_240_400(benchmark::Bench& bench) { TVRF_DKGReceiveContribution(bench, 240, 400); }

BENCHMARK(P384_MulGen, benchmark::PriorityLevel::HIGH)
BENCHMARK(P384_Mul, benchmark::PriorityLevel::HIGH)
BENCHMARK(P384_HashToCurve, benchmark::PriorityLevel::HIGH)
BENCHMARK(P384_EcdsaSign, benchmark::PriorityLevel::HIGH)
BENCHMARK(P384_EcdsaVerify, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_Evaluate, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_VerifyPartial, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_BuildCertificate_45_60, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_BuildCertificate_67_100, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_BuildCertificate_240_400, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_VerifyCertificate_45_60, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_VerifyCertificate_67_100, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_VerifyCertificate_240_400, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_VerifyCertificateBatchForm_45_60, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_VerifyCertificateBatchForm_67_100, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_VerifyCertificateBatchForm_240_400, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_PublicShares_45_60, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_PublicShares_67_100, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_PublicShares_240_400, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_Combine_45_60, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_Combine_67_100, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_Combine_240_400, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_DeserializeCertificate_45_60, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_DeserializeCertificate_240_400, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_Deal_45_60, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_Deal_240_400, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_VerifyShare_45_60, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_VerifyShare_240_400, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_DKGDecodeContribution_45_60, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_DKGDecodeContribution_67_100, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_DKGDecodeContribution_240_400, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_DKGReceiveContribution_45_60, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_DKGReceiveContribution_67_100, benchmark::PriorityLevel::HIGH)
BENCHMARK(TVRF_DKGReceiveContribution_240_400, benchmark::PriorityLevel::HIGH)

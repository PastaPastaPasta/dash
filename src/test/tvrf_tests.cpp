// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <tvrf/opkey.h>
#include <tvrf/tvrf.h>

#include <hash.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <numeric>
#include <string>
#include <vector>

using p384::Point;
using p384::Scalar;

namespace {
Scalar ScalarFromHex(const std::string& hex)
{
    const auto parsed{Scalar::FromBytes(ParseHex(hex))};
    BOOST_REQUIRE(parsed.has_value());
    return *parsed;
}

Point PointFromHex(const std::string& hex)
{
    const auto parsed{Point::FromCompressed(ParseHex(hex))};
    BOOST_REQUIRE(parsed.has_value());
    return *parsed;
}

template <typename T>
T FromHex(const std::string& hex)
{
    DataStream ss{ParseHex(hex)};
    T obj;
    ss >> obj;
    BOOST_CHECK(ss.empty());
    return obj;
}

template <typename T>
std::string ToHex(const T& obj)
{
    DataStream ss{};
    ss << obj;
    return HexStr(ss);
}

template <typename T>
bool Parses(const std::string& hex)
{
    try {
        DataStream ss{ParseHex(hex)};
        T obj;
        ss >> obj;
        return ss.empty();
    } catch (const std::ios_base::failure&) {
        return false;
    }
}

uint256 MessageHash(const std::string& text) { return (HashWriter{} << text).GetSHA256(); }

/** A quorum whose key was dealt by one dealer, which is all the VRF itself needs. */
struct TestQuorum {
    tvrf::Dealing dealing;
    std::shared_ptr<tvrf::QuorumKey> key;

    TestQuorum(size_t threshold, size_t members) :
        dealing{tvrf::Deal(threshold, members)}, key{std::make_shared<tvrf::QuorumKey>(dealing.vvec, members)}
    {
    }

    tvrf::PartialEval Evaluate(size_t index, const tvrf::MessageContext& ctx) const
    {
        return tvrf::Evaluate(dealing.shares[index], key->PublicShare(index), ctx);
    }

    tvrf::Certificate Certify(const std::vector<uint16_t>& indexes, const uint256& msg) const
    {
        const tvrf::MessageContext ctx{msg};
        std::vector<std::pair<uint16_t, tvrf::PartialEval>> evals;
        for (const uint16_t index : indexes) evals.emplace_back(index, Evaluate(index, ctx));
        const auto cert{tvrf::BuildCertificate(key->Members(), key->Threshold(), evals)};
        BOOST_REQUIRE(cert.has_value());
        return *cert;
    }
};

std::vector<uint16_t> Range(uint16_t first, uint16_t count)
{
    std::vector<uint16_t> indexes(count);
    std::iota(indexes.begin(), indexes.end(), first);
    return indexes;
}

// Computed by test/functional/test_framework/tvrf.py, which is written from the DIP text
// and shares no code with src/tvrf: a 3-of-5 quorum with fixed coefficients and nonces.
const std::vector<std::string> KAT_COEFFICIENTS{
        "6104a4e2f41d0ce7d83039a706fd671afcff4758141f5f0ff6c37a7c4d64b79fc7130233fd1f055b93e0cf550539a136",
        "830b002dd9c06d69327ce3ce3555b2ddccc7948cc8e85a4350393c9a503db585ba4abf3e36663f83b1e79725af495501",
        "1cc612803ff00528a582f4c4a78783799c3e4d48e7920799780d06b47e7bfa9335f4bbaeafb918a2d59c8bd72c76e780",
    };
const std::vector<std::string> KAT_VVEC{
        "033cb794f4a2689f7a4717f169dd50ff82f7d1242c5ecaac2eb74a52306bcd49350ea57cd60d4261a7c2a7577619a64cf3",
        "025179a73709c2cb6c939dc733a664f9d08d6fc7e93e8f7a18264c56ce6187e7b6c37dfd254972b40a6fd728c681c28ea4",
        "02a5ae739e8f45c986a3e6d8e4d657801f4b357cd47d5239140c91840f0ff2fc233f37769a46755f549e1595e5861e6aed",
    };
const std::vector<std::string> KAT_SHARES{
        "00d5b7910dcd7f79b0301239e3da9d726605292dc499c0ecf7a6704927e739d95f386f6e9a8db6072e78d8e71434b444",
        "da32ef3fa75dfc5cd335d4560fc6dabd0787a595443831fcb006c100f398df18bb6161b8e01f3f736136139248e2bfc5",
        "ed1c4beec0ce839141417ffb8ac21efae186bc8e92fab23f911dd19fc80b4b9f2b59bdae3c7252aa52404c8109b970d3",
        "3991cd9e5a1f1516fa53152a54cc6a2bf4026e19b0e141b59aeba225a53e7f6caf21834eaf86efac019783b356b8c76e",
        "bf93744e734fb0edfe6a93e26de5bc503efaba369debe05e5c36cd9673a0d63ff6eccdfecabe656e4913ebfec96b167c",
    };
const std::vector<std::string> KAT_PK_SHARES{
        "03e95ff7eefd02cd36a11dc8d3528c81a3735060a4728afa21e30d2a0fcc1d3fd4b1d04ea43055e5346d2d627336baf5cb",
        "03934cb2cd5683bb698eac750d12afc38a43924bf97d779d6345e93a3ed1d0a6c3de41c163169b63841c13c143e58ca9bb",
        "02446e0b7626f7b39b9eda497e04710094e4b7ce0a9dacf12f72d33d9a0b30a5a75a52acfca5771ab6bbd04fec18e9e836",
        "02023a6b6154c36b59e7f4bf22c12ed8a0aeb377370b43e3d013aecdbab6d8baf04fd5469a3c836eba7db7ae900c6cf85c",
        "0308d3fdd80b1430e245bbe03eaa6e0cf7586d342e288d1d988dc2548b6bc3b65696546882c7538f84349613e10e3050dc",
    };
const std::vector<std::string> KAT_EVALS{
        "02eb623d98f7ef55f6a68dd55336e60d7fd86ca0715e2c59fd5936dc02998503138153347f862411ef7cbe38853be9307d06ed30a7858eabcfe5bcfbab5b887a9f0e4308edf753581d24facbb872112be630fdf9a829c77cf7bdc1be230eab99fb6423798ae1f7f25a1dc8384f6d41647f",
        "03faddfdb809a5d1edbed05f9bf856017ea8137317c9844e87bec719012d5aa0d47b1b3a29fad4a8eb8780f13e75f67edb2c9def78bf2dfa8a383c55659c222c68591cb2fa3938eb9ab65abcb9a7c9ad5b4e97e64e56ce55b467203edc6ccf38cb6f07bdf5060e20400a99134387261f04",
        "03afb5a58b285adb10d1f83ebdd545008a426147747167d2f4d83994cf90c89db0c0a952d5df85ecfcdc94641cc484d1fca343fb70c164551577c0f84005cfac17f6c9ae97e1eac1e86269ca14773b9e7474a934c0e0a4d0321105d7c2d0634457e329f9c8e4c9189d43694ea7b3e2880c",
        "02ba5aec9020f3cb8d4c5c2a80c417629e1a1d57a16b10a8efd30c8382e8eab642ffb9b5bf969369dfaf344300d118c73566e33e0861a537c0efaeefa6027754449789c4984b3a4a6b5079dab92799f900d3360e8734f08d55fac886fb283526bdae74a665c27c67894442a425d6ac92ee",
        "038a6064bbaea95bd7a50e6d6133b462082c82acfc68ca1333d9ef1917ce6680d5ad2010d999b4b55eaac9247209fc028ea25611fc1fb8beb98620023d75ef607af12de10678db3018b39e3d76ded813d248bd8a12664ce28047ae0946c3d69ead492e677ba3398870690e3d07bc6326e6",
    };
const std::string KAT_MSG{"4841d3c574802e64b4f17150203e50ed6c90fb880ea22410531f55292d5f1502"};
const std::string KAT_H{"026b32f157f5bf3912d8502b468c69b47268f5470ca71d7b120e2110d64a5c1eb7b9f2dde883081fad1770a0e638a221b8"};
const std::string KAT_CERT_024{"051502eb623d98f7ef55f6a68dd55336e60d7fd86ca0715e2c59fd5936dc02998503138153347f862411ef7cbe38853be9307d06ed30a7858eabcfe5bcfbab5b887a9f0e4308edf753581d24facbb872112be630fdf9a829c77cf7bdc1be230eab99fb6423798ae1f7f25a1dc8384f6d41647f03afb5a58b285adb10d1f83ebdd545008a426147747167d2f4d83994cf90c89db0c0a952d5df85ecfcdc94641cc484d1fca343fb70c164551577c0f84005cfac17f6c9ae97e1eac1e86269ca14773b9e7474a934c0e0a4d0321105d7c2d0634457e329f9c8e4c9189d43694ea7b3e2880c038a6064bbaea95bd7a50e6d6133b462082c82acfc68ca1333d9ef1917ce6680d5ad2010d999b4b55eaac9247209fc028ea25611fc1fb8beb98620023d75ef607af12de10678db3018b39e3d76ded813d248bd8a12664ce28047ae0946c3d69ead492e677ba3398870690e3d07bc6326e6"};
const std::string KAT_SIGMA{"033dc57fd82f45781c74a427cd5b972efa79f29c1f916648e4c75206618947646ee66a274e249f34243689fbab0409a3cc"};
const std::string KAT_VVEC_HASH{"89c747a78d29a377642ec0708ea5bea3eefdfa04349b6482603f93cb04472e2f"};
const std::vector<std::string> KAT_LAGRANGE_024{
        "5fffffffffffffffffffffffffffffffffffffffffffffffeac53d10bb94b133c109c522db423ece18d889880cc9ef8d",
        "bfffffffffffffffffffffffffffffffffffffffffffffffd58a7a217729626782138a45b6847d9c31b113101993df15",
        "dfffffffffffffffffffffffffffffffffffffffffffffffce76e3d1b5b048236d16cbfbff9a928b8f4e963d732c8445",
    };
const std::string KAT_OPKEY{"dd6a184deb76221f272a098a7ad6dd2b72b5f9e25b28f62a45d5ae5123695d7e2448f348dca2f24295f524b95aa92d19"};
const std::string KAT_OPPUB{"03783f4aa58f631e11643e4f2c26fda637eb3d29db1ea7e4353fb4b142f150568a4658e4a44b8bfdebe3f7fa15d3d108e8"};
const std::string KAT_SIGHASH{"804a3c83f9330059a0ba97280e02aa3cf14286f73219dd97fbb253f046b80773"};
const std::string KAT_SIG{"79edef93ccee4c725e62ff1a93e0b9ed91aa60679a25d18ad3487877961b5adfa61ab744b10f392ed4ff9baa4b0059a04871af5683352da00f4b4121ee8eb346f9a7dfb77a1c6dfc9a7b86f84604e82e828954cef05479342ab326a25c02bf4e"};
const std::string KAT_CONTEXT{"a4bcd39a363572f479e702270ccfb31b4d455ac1e6e526dd25cda0934e75701d"};
const std::string KAT_EPHEMERAL{"0378f738bb3b3743c529726dec2ffca7491dab3d69110da0077735ebf045cc6a9306a04e7ed42c0e174b739d55999747e3"};
const std::string KAT_BLOB{"279bcf21b9bcabcec6dec6e821787b64c7e9bebb424f82f1fd6e9bd8bc09c79825e43fbf79228c3c549d76eb902de75466eca6b2adb75cd16235422eb9dfbaf9"};
} // namespace

BOOST_FIXTURE_TEST_SUITE(tvrf_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(known_answers)
{
    std::vector<Point> vvec;
    for (const auto& hex : KAT_VVEC) vvec.push_back(PointFromHex(hex));
    const tvrf::QuorumKey key{vvec, KAT_SHARES.size()};
    const uint256 msg{ParseHex(KAT_MSG)};
    const tvrf::MessageContext ctx{msg};

    BOOST_CHECK_EQUAL(HexStr(ctx.HBytes()), KAT_H);
    BOOST_CHECK_EQUAL(HexStr(tvrf::HashVerificationVector(vvec)), KAT_VVEC_HASH);
    BOOST_CHECK(key.PublicKey() == Point::MulGen(ScalarFromHex(KAT_COEFFICIENTS[0])));

    for (size_t i{0}; i < KAT_SHARES.size(); ++i) {
        const Scalar share{ScalarFromHex(KAT_SHARES[i])};
        BOOST_CHECK_EQUAL(HexStr(key.PublicShare(i).ToCompressed()), KAT_PK_SHARES[i]);
        BOOST_CHECK(tvrf::VerifyShare(vvec, i, share));
        BOOST_CHECK(!tvrf::VerifyShare(vvec, (i + 1) % KAT_SHARES.size(), share));

        // The reference implementation's evaluation verifies here, and ours has the same sigma.
        const auto eval{FromHex<tvrf::PartialEval>(KAT_EVALS[i])};
        BOOST_CHECK(tvrf::VerifyPartial(key.PublicShare(i), ctx, eval));
        BOOST_CHECK_EQUAL(ToHex(eval), KAT_EVALS[i]);
        const auto ours{tvrf::Evaluate(share, key.PublicShare(i), ctx)};
        BOOST_CHECK(ours.sigma == eval.sigma);
        BOOST_CHECK(tvrf::VerifyPartial(key.PublicShare(i), ctx, ours));
    }

    const auto cert{FromHex<tvrf::Certificate>(KAT_CERT_024)};
    BOOST_CHECK_EQUAL(ToHex(cert), KAT_CERT_024);
    BOOST_CHECK_EQUAL(KAT_CERT_024.size() / 2, tvrf::CertificateSize(5, 3));
    BOOST_CHECK(tvrf::VerifyCertificate(key, msg, cert));
    const auto sigma{tvrf::Combine(cert)};
    BOOST_REQUIRE(sigma.has_value());
    BOOST_CHECK_EQUAL(HexStr(sigma->ToCompressed()), KAT_SIGMA);
    BOOST_CHECK(*sigma == ctx.H().Mul(ScalarFromHex(KAT_COEFFICIENTS[0])));

    const std::vector<uint16_t> indexes{0, 2, 4};
    const auto lagrange{tvrf::LagrangeCoefficientsAtZero(indexes)};
    BOOST_REQUIRE_EQUAL(lagrange.size(), 3U);
    for (size_t i{0}; i < 3; ++i) BOOST_CHECK_EQUAL(HexStr(lagrange[i].ToBytes()), KAT_LAGRANGE_024[i]);
}

BOOST_AUTO_TEST_CASE(sizes)
{
    BOOST_CHECK_EQUAL(tvrf::PartialEval::SIZE, 113U);
    BOOST_CHECK_EQUAL(tvrf::CertificateSize(60, 45), 5094U);
    BOOST_CHECK_EQUAL(tvrf::CertificateSize(100, 67), 7585U);
    BOOST_CHECK_EQUAL(tvrf::CertificateSize(400, 240), 27173U);
    BOOST_CHECK_EQUAL(tvrf::CertificateSize(400, 340), 38473U);
}

// A certificate from any threshold-sized set of members verifies, and every one of them
// combines to the same value x * H, at the three production quorum shapes.
BOOST_AUTO_TEST_CASE(unique_output_at_quorum_shapes)
{
    struct Shape { size_t threshold, members; };
    for (const Shape shape : {Shape{45, 60}, Shape{67, 100}, Shape{240, 400}}) {
        const TestQuorum quorum{shape.threshold, shape.members};
        const uint256 msg{MessageHash("shape " + ToString(shape.members))};
        const uint16_t t{static_cast<uint16_t>(shape.threshold)};
        const uint16_t n{static_cast<uint16_t>(shape.members)};

        const auto first{quorum.Certify(Range(0, t), msg)};
        const auto last{quorum.Certify(Range(n - t, t), msg)};
        BOOST_CHECK(!(first == last));
        for (const auto& cert : {first, last}) {
            BOOST_CHECK(tvrf::VerifyCertificate(*quorum.key, msg, cert));
            BOOST_CHECK_EQUAL(ToHex(cert).size() / 2, tvrf::CertificateSize(shape.members, shape.threshold));
            BOOST_CHECK(FromHex<tvrf::Certificate>(ToHex(cert)) == cert);
        }
        const auto sigma{tvrf::Combine(first)};
        BOOST_REQUIRE(sigma.has_value());
        BOOST_CHECK(*sigma == *tvrf::Combine(last));
        BOOST_CHECK(*sigma == tvrf::HashToGroup(msg).Mul(quorum.dealing.secret));

        // Another message gives another value, and the certificate does not carry over.
        const uint256 other{MessageHash("other")};
        BOOST_CHECK(!tvrf::VerifyCertificate(*quorum.key, other, first));
        BOOST_CHECK(!(*tvrf::Combine(quorum.Certify(Range(0, t), other)) == *sigma));
    }
}

// Two proofs with one nonce and two challenges give the key share away: z1 - z2 = (c1 - c2) * x.
// The nonce is therefore a function of everything the challenge depends on, so that it cannot
// meet a second challenge even when the randomness repeats (a machine restored from a snapshot).
BOOST_AUTO_TEST_CASE(nonce_binds_everything_the_challenge_depends_on)
{
    const tvrf::Dealing dealing{tvrf::Deal(2, 3)};
    const tvrf::QuorumKey key{dealing.vvec, 3};
    const tvrf::MessageContext ctx{uint256S("11")};
    const tvrf::MessageContext other_ctx{uint256S("12")};
    std::array<uint8_t, 32> randomness{};
    randomness.fill(0x5a);
    std::array<uint8_t, 32> other_randomness{randomness};
    other_randomness[31] ^= 1;

    const auto nonce{tvrf::detail::DeriveNonce(dealing.shares[0], key.PublicShare(0), ctx.HBytes(), randomness)};
    BOOST_CHECK(!nonce.IsZero());
    // the same inputs: the same nonce, hence the same challenge and the same proof
    BOOST_CHECK(nonce == tvrf::detail::DeriveNonce(dealing.shares[0], key.PublicShare(0), ctx.HBytes(), randomness));
    // anything else: another nonce
    BOOST_CHECK(nonce != tvrf::detail::DeriveNonce(dealing.shares[0], key.PublicShare(0), other_ctx.HBytes(), randomness));
    BOOST_CHECK(nonce != tvrf::detail::DeriveNonce(dealing.shares[0], key.PublicShare(1), ctx.HBytes(), randomness));
    BOOST_CHECK(nonce != tvrf::detail::DeriveNonce(dealing.shares[1], key.PublicShare(0), ctx.HBytes(), randomness));
    BOOST_CHECK(nonce != tvrf::detail::DeriveNonce(dealing.shares[0], key.PublicShare(0), ctx.HBytes(), other_randomness));

    // Signing the same message twice gives two valid proofs of one value, and no second value
    const auto first{tvrf::Evaluate(dealing.shares[0], key.PublicShare(0), ctx)};
    const auto second{tvrf::Evaluate(dealing.shares[0], key.PublicShare(0), ctx)};
    BOOST_CHECK(first.sigma == second.sigma);
    BOOST_CHECK(tvrf::VerifyPartial(key.PublicShare(0), ctx, first) && tvrf::VerifyPartial(key.PublicShare(0), ctx, second));
}

BOOST_AUTO_TEST_CASE(rejects_bad_partial_evaluations)
{
    const TestQuorum quorum{3, 5};
    const TestQuorum stranger{3, 5};
    const uint256 msg{MessageHash("message")};
    const tvrf::MessageContext ctx{msg};
    const tvrf::MessageContext other_ctx{MessageHash("other")};
    const Point pk{quorum.key->PublicShare(1)};
    const auto eval{quorum.Evaluate(1, ctx)};
    BOOST_REQUIRE(tvrf::VerifyPartial(pk, ctx, eval));

    // Two evaluations of one message by one member differ in the proof, not in sigma.
    const auto again{quorum.Evaluate(1, ctx)};
    BOOST_CHECK(again.sigma == eval.sigma);
    BOOST_CHECK(!(again == eval));

    BOOST_CHECK(!tvrf::VerifyPartial(quorum.key->PublicShare(2), ctx, eval));
    BOOST_CHECK(!tvrf::VerifyPartial(stranger.key->PublicShare(1), ctx, eval));
    BOOST_CHECK(!tvrf::VerifyPartial(pk, other_ctx, eval));
    BOOST_CHECK(!tvrf::VerifyPartial(Point{}, ctx, eval));

    auto bad{eval};
    bad.sigma = eval.sigma + Point::Generator();
    BOOST_CHECK(!tvrf::VerifyPartial(pk, ctx, bad));
    bad = eval;
    bad.sigma = eval.sigma.Negate();
    BOOST_CHECK(!tvrf::VerifyPartial(pk, ctx, bad));
    bad = eval;
    bad.sigma = Point{};
    BOOST_CHECK(!tvrf::VerifyPartial(pk, ctx, bad));
    bad = eval;
    bad.c[15] ^= 1;
    BOOST_CHECK(!tvrf::VerifyPartial(pk, ctx, bad));
    bad = eval;
    bad.c[0] ^= 0x80;
    BOOST_CHECK(!tvrf::VerifyPartial(pk, ctx, bad));
    bad = eval;
    bad.z = eval.z + Scalar{1};
    BOOST_CHECK(!tvrf::VerifyPartial(pk, ctx, bad));
    bad = eval;
    bad.z = Scalar{};
    BOOST_CHECK(!tvrf::VerifyPartial(pk, ctx, bad));

    // A member cannot pass off a value made with a different exponent: the proof is for
    // sigma = x_i * H only, even when it knows the exponent it used.
    const Scalar wrong{tvrf::RandomScalar()};
    BOOST_CHECK(!tvrf::VerifyPartial(pk, ctx, tvrf::Evaluate(wrong, pk, ctx)));
    const auto other_key{tvrf::Evaluate(wrong, Point::MulGen(wrong), ctx)};
    BOOST_CHECK(tvrf::VerifyPartial(Point::MulGen(wrong), ctx, other_key));
    BOOST_CHECK(!tvrf::VerifyPartial(pk, ctx, other_key));

    // Encodings: 113 bytes, a valid point, a scalar below the group order.
    const std::string hex{ToHex(eval)};
    BOOST_CHECK_EQUAL(hex.size(), 2 * tvrf::PartialEval::SIZE);
    BOOST_CHECK(Parses<tvrf::PartialEval>(hex));
    BOOST_CHECK(!Parses<tvrf::PartialEval>(hex.substr(0, hex.size() - 2)));
    BOOST_CHECK(!Parses<tvrf::PartialEval>(hex + "00"));
    BOOST_CHECK(!Parses<tvrf::PartialEval>("04" + hex.substr(2)));
    BOOST_CHECK(!Parses<tvrf::PartialEval>(std::string(98, '0') + hex.substr(98)));
    BOOST_CHECK(!Parses<tvrf::PartialEval>(hex.substr(0, 130) + std::string(96, 'f')));
    BOOST_CHECK(!Parses<tvrf::PartialEval>(
        hex.substr(0, 130) + "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"));
}

BOOST_AUTO_TEST_CASE(rejects_bad_certificates)
{
    const TestQuorum quorum{3, 5};
    const TestQuorum stranger{3, 5};
    const uint256 msg{MessageHash("message")};
    const tvrf::MessageContext ctx{msg};
    const auto cert{quorum.Certify({0, 2, 4}, msg)};
    BOOST_REQUIRE(tvrf::VerifyCertificate(*quorum.key, msg, cert));
    BOOST_CHECK(!tvrf::VerifyCertificate(*stranger.key, msg, cert));
    BOOST_CHECK(!tvrf::VerifyCertificate(*quorum.key, MessageHash("other"), cert));

    // The same quorum key seen as a quorum of another size.
    BOOST_CHECK(!tvrf::VerifyCertificate(tvrf::QuorumKey{quorum.dealing.vvec, 6}, msg, cert));

    // Too few and too many signers.
    auto bad{cert};
    bad.signers[4] = false;
    bad.evals.pop_back();
    BOOST_CHECK(!tvrf::VerifyCertificate(*quorum.key, msg, bad));
    bad = cert;
    bad.signers[1] = true;
    bad.evals.insert(bad.evals.begin() + 1, quorum.Evaluate(1, ctx));
    BOOST_CHECK(!tvrf::VerifyCertificate(*quorum.key, msg, bad));

    // The signer set and the evaluations disagree.
    bad = cert;
    bad.evals.pop_back();
    BOOST_CHECK(!tvrf::VerifyCertificate(*quorum.key, msg, bad));
    BOOST_CHECK(!tvrf::Combine(bad).has_value());
    bad = cert;
    std::swap(bad.evals[0], bad.evals[1]);
    BOOST_CHECK(!tvrf::VerifyCertificate(*quorum.key, msg, bad));
    bad = cert;
    bad.signers[2] = false;
    bad.signers[3] = true;
    BOOST_CHECK(!tvrf::VerifyCertificate(*quorum.key, msg, bad));

    // One member counted twice.
    bad = cert;
    bad.evals[1] = bad.evals[0];
    BOOST_CHECK(!tvrf::VerifyCertificate(*quorum.key, msg, bad));

    // One bad evaluation among good ones.
    bad = cert;
    bad.evals[2].z = bad.evals[2].z + Scalar{1};
    BOOST_CHECK(!tvrf::VerifyCertificate(*quorum.key, msg, bad));

    BOOST_CHECK(!tvrf::VerifyCertificate(*quorum.key, msg, tvrf::Certificate{}));
    BOOST_CHECK(!tvrf::Combine(tvrf::Certificate{}).has_value());

    // BuildCertificate takes exactly the threshold, from the lowest members offered.
    const auto e0{quorum.Evaluate(0, ctx)};
    const auto e1{quorum.Evaluate(1, ctx)};
    const auto e3{quorum.Evaluate(3, ctx)};
    const auto e4{quorum.Evaluate(4, ctx)};
    BOOST_CHECK(!tvrf::BuildCertificate(5, 3, {{0, e0}, {1, e1}}).has_value());
    BOOST_CHECK(!tvrf::BuildCertificate(5, 3, {{0, e0}, {1, e1}, {1, e1}}).has_value());
    BOOST_CHECK(!tvrf::BuildCertificate(5, 3, {{0, e0}, {1, e1}, {5, e4}}).has_value());
    BOOST_CHECK(!tvrf::BuildCertificate(5, 0, {}).has_value());
    BOOST_CHECK(!tvrf::BuildCertificate(5, 6, {}).has_value());
    BOOST_CHECK(!tvrf::BuildCertificate(401, 3, {}).has_value());
    const auto built{tvrf::BuildCertificate(5, 3, {{4, e4}, {3, e3}, {1, e1}, {0, e0}})};
    BOOST_REQUIRE(built.has_value());
    BOOST_CHECK((built->SignerIndexes() == std::vector<uint16_t>{0, 1, 3}));
    BOOST_CHECK(tvrf::VerifyCertificate(*quorum.key, msg, *built));
    BOOST_CHECK(*tvrf::Combine(*built) == *tvrf::Combine(cert));
}

BOOST_AUTO_TEST_CASE(rejects_malformed_certificate_encodings)
{
    const TestQuorum quorum{3, 5};
    const std::string hex{ToHex(quorum.Certify({0, 2, 4}, MessageHash("message")))};
    BOOST_REQUIRE(Parses<tvrf::Certificate>(hex));
    BOOST_CHECK_EQUAL(hex.substr(0, 4), "0515");
    const std::string evals{hex.substr(4)};

    BOOST_CHECK(!Parses<tvrf::Certificate>(""));
    BOOST_CHECK(!Parses<tvrf::Certificate>("05"));
    BOOST_CHECK(!Parses<tvrf::Certificate>(hex.substr(0, hex.size() - 2)));
    BOOST_CHECK(!Parses<tvrf::Certificate>(hex + "00"));
    // A bit beyond the five members.
    BOOST_CHECK(!Parses<tvrf::Certificate>("0535" + evals));
    BOOST_CHECK(!Parses<tvrf::Certificate>("0595" + evals));
    // More and fewer bits than evaluations.
    BOOST_CHECK(!Parses<tvrf::Certificate>("0517" + evals));
    BOOST_CHECK(!Parses<tvrf::Certificate>("0505" + evals));
    // A non-canonical compact size, and a quorum above the maximum size.
    BOOST_CHECK(!Parses<tvrf::Certificate>("fd0500" + hex.substr(2)));
    BOOST_CHECK(!Parses<tvrf::Certificate>("fd9101" + std::string(2 * 51, '0')));
    BOOST_CHECK(!Parses<tvrf::Certificate>("fe00000100" + std::string(64, '0')));
    BOOST_CHECK(Parses<tvrf::Certificate>("fd9001" + std::string(2 * 50, '0')));
    // No signers at all parses, and is not a valid certificate for any quorum.
    BOOST_CHECK(Parses<tvrf::Certificate>("0500"));
    BOOST_CHECK(Parses<tvrf::Certificate>("00"));
    BOOST_CHECK(FromHex<tvrf::Certificate>("00").IsNull());
    BOOST_CHECK(!tvrf::VerifyCertificate(*quorum.key, MessageHash("message"), FromHex<tvrf::Certificate>("0500")));
    // An evaluation that is not a point.
    BOOST_CHECK(!Parses<tvrf::Certificate>("0515" + std::string(98, '0') + evals.substr(98)));
}

BOOST_AUTO_TEST_CASE(lagrange_interpolation)
{
    // sum_i lambda_i * f(i + 1) = f(0) for any threshold-sized set of members.
    const tvrf::Dealing dealing{tvrf::Deal(7, 400)};
    for (const std::vector<uint16_t>& indexes :
         {std::vector<uint16_t>{0, 1, 2, 3, 4, 5, 6}, std::vector<uint16_t>{393, 394, 395, 396, 397, 398, 399},
          std::vector<uint16_t>{399, 0, 200, 17, 3, 256, 255}}) {
        const auto lagrange{tvrf::LagrangeCoefficientsAtZero(indexes)};
        Scalar sum;
        for (size_t i{0}; i < indexes.size(); ++i) sum = sum + lagrange[i] * dealing.shares[indexes[i]];
        BOOST_CHECK(sum == dealing.secret);
    }
    BOOST_CHECK(tvrf::LagrangeCoefficientsAtZero({}).empty());
    const std::vector<uint16_t> single{9};
    BOOST_CHECK(tvrf::LagrangeCoefficientsAtZero(single)[0] == Scalar{1});
}

// The key generation arithmetic: several dealers, complaints against a bad share, the
// aggregated key and shares.
BOOST_AUTO_TEST_CASE(distributed_key_generation)
{
    constexpr size_t THRESHOLD{3};
    constexpr size_t MEMBERS{5};
    std::vector<tvrf::Dealing> dealings;
    for (size_t dealer{0}; dealer < MEMBERS; ++dealer) dealings.push_back(tvrf::Deal(THRESHOLD, MEMBERS));

    for (const auto& dealing : dealings) {
        BOOST_CHECK_EQUAL(dealing.vvec.size(), THRESHOLD);
        BOOST_CHECK_EQUAL(dealing.shares.size(), MEMBERS);
        BOOST_CHECK(dealing.vvec[0] == Point::MulGen(dealing.secret));
        for (size_t i{0}; i < MEMBERS; ++i) {
            BOOST_CHECK(tvrf::VerifyShare(dealing.vvec, i, dealing.shares[i]));
            BOOST_CHECK(!tvrf::VerifyShare(dealing.vvec, i, dealing.shares[i] + Scalar{1}));
            BOOST_CHECK(!tvrf::VerifyShare(dealing.vvec, i, dealing.shares[(i + 1) % MEMBERS]));
        }
    }
    BOOST_CHECK(!tvrf::VerifyShare(dealings[0].vvec, 0, Scalar{}));
    BOOST_CHECK(!tvrf::VerifyShare({}, 0, dealings[0].shares[0]));

    // Dealer 4 is disqualified; the quorum key comes from the other four.
    std::vector<std::vector<Point>> vvecs;
    for (size_t dealer{0}; dealer < 4; ++dealer) vvecs.push_back(dealings[dealer].vvec);
    const auto vvec{tvrf::AggregateVerificationVectors(vvecs)};
    BOOST_REQUIRE_EQUAL(vvec.size(), THRESHOLD);
    const tvrf::QuorumKey key{vvec, MEMBERS};

    Scalar secret;
    for (size_t dealer{0}; dealer < 4; ++dealer) secret = secret + dealings[dealer].secret;
    BOOST_CHECK(key.PublicKey() == Point::MulGen(secret));

    std::vector<Scalar> shares(MEMBERS);
    for (size_t i{0}; i < MEMBERS; ++i) {
        for (size_t dealer{0}; dealer < 4; ++dealer) shares[i] = shares[i] + dealings[dealer].shares[i];
        BOOST_CHECK(tvrf::VerifyShare(vvec, i, shares[i]));
        BOOST_CHECK(key.PublicShare(i) == Point::MulGen(shares[i]));
    }

    const uint256 msg{MessageHash("dkg")};
    const tvrf::MessageContext ctx{msg};
    std::vector<std::pair<uint16_t, tvrf::PartialEval>> evals;
    for (const uint16_t i : {1, 3, 4}) evals.emplace_back(i, tvrf::Evaluate(shares[i], key.PublicShare(i), ctx));
    const auto cert{tvrf::BuildCertificate(MEMBERS, THRESHOLD, evals)};
    BOOST_REQUIRE(cert.has_value());
    BOOST_CHECK(tvrf::VerifyCertificate(key, msg, *cert));
    BOOST_CHECK(*tvrf::Combine(*cert) == ctx.H().Mul(secret));

    // Vectors of different length do not aggregate.
    vvecs.push_back(tvrf::Deal(THRESHOLD + 1, MEMBERS).vvec);
    BOOST_CHECK(tvrf::AggregateVerificationVectors(vvecs).empty());
    BOOST_CHECK(tvrf::AggregateVerificationVectors({}).empty());
}

BOOST_AUTO_TEST_CASE(operator_signatures)
{
    // Known answer from the reference implementation.
    const Point kat_pubkey{PointFromHex(KAT_OPPUB)};
    BOOST_CHECK(kat_pubkey == Point::MulGen(ScalarFromHex(KAT_OPKEY)));
    const uint256 kat_hash{ParseHex(KAT_SIGHASH)};
    const auto kat_sig{FromHex<tvrf::EcdsaSig>(KAT_SIG)};
    BOOST_CHECK(tvrf::VerifyEcdsa(kat_pubkey, kat_hash, kat_sig));

    const Scalar seckey{tvrf::RandomScalar()};
    const Point pubkey{Point::MulGen(seckey)};
    const uint256 hash{MessageHash("signed")};
    for (int i{0}; i < 8; ++i) {
        const auto sig{tvrf::SignEcdsa(seckey, hash)};
        BOOST_CHECK(tvrf::VerifyEcdsa(pubkey, hash, sig));
        BOOST_CHECK(!tvrf::VerifyEcdsa(pubkey, MessageHash("other"), sig));
        BOOST_CHECK(!tvrf::VerifyEcdsa(kat_pubkey, hash, sig));
        BOOST_CHECK(!tvrf::VerifyEcdsa(Point{}, hash, sig));

        // The other s for the same r is a valid ECDSA signature that is refused here.
        auto high{sig};
        const auto negated{Scalar::FromBytes(Span{sig.bytes}.subspan(48))->Negate().ToBytes()};
        std::copy(negated.begin(), negated.end(), high.bytes.begin() + 48);
        BOOST_CHECK(!tvrf::VerifyEcdsa(pubkey, hash, high));

        auto bad{sig};
        bad.bytes[10] ^= 1;
        BOOST_CHECK(!tvrf::VerifyEcdsa(pubkey, hash, bad));
        bad = sig;
        bad.bytes[95] ^= 1;
        BOOST_CHECK(!tvrf::VerifyEcdsa(pubkey, hash, bad));
    }
    BOOST_CHECK(tvrf::EcdsaSig{}.IsNull());
    BOOST_CHECK(!tvrf::VerifyEcdsa(pubkey, hash, tvrf::EcdsaSig{}));
    BOOST_CHECK(!kat_sig.IsNull());
    BOOST_CHECK_EQUAL(ToHex(kat_sig).size(), 2 * tvrf::ECDSA_SIG_SIZE);
}

BOOST_AUTO_TEST_CASE(share_encryption)
{
    // Known answer from the reference implementation: member 3's share of the 3-of-5 quorum.
    const Scalar kat_seckey{ScalarFromHex(KAT_OPKEY)};
    const Point kat_pubkey{PointFromHex(KAT_OPPUB)};
    const uint256 kat_context{ParseHex(KAT_CONTEXT)};
    tvrf::EncryptedShares kat;
    kat.ephemeral = PointFromHex(KAT_EPHEMERAL);
    kat.blobs.assign(5, {});
    const auto blob{ParseHex(KAT_BLOB)};
    std::copy(blob.begin(), blob.end(), kat.blobs[3].begin());
    const auto kat_share{tvrf::DecryptShare(kat, 3, kat_seckey, kat_pubkey, kat_context)};
    BOOST_REQUIRE(kat_share.has_value());
    BOOST_CHECK(*kat_share == ScalarFromHex(KAT_SHARES[3]));

    constexpr size_t MEMBERS{5};
    std::vector<Scalar> seckeys;
    std::vector<std::optional<Point>> pubkeys;
    for (size_t i{0}; i < MEMBERS; ++i) {
        seckeys.push_back(tvrf::RandomScalar());
        pubkeys.emplace_back(Point::MulGen(seckeys.back()));
    }
    // Member 2 has no registered key.
    pubkeys[2].reset();
    const tvrf::Dealing dealing{tvrf::Deal(3, MEMBERS)};
    const uint256 context{MessageHash("context")};
    const auto encrypted{tvrf::EncryptShares(pubkeys, dealing.shares, context)};
    BOOST_CHECK_EQUAL(encrypted.blobs.size(), MEMBERS);
    BOOST_CHECK_EQUAL(ToHex(encrypted).size() / 2, p384::POINT_SIZE + 1 + MEMBERS * tvrf::ENCRYPTED_SHARE_SIZE);

    const auto decoded{FromHex<tvrf::EncryptedShares>(ToHex(encrypted))};
    for (size_t i{0}; i < MEMBERS; ++i) {
        const Point pubkey{Point::MulGen(seckeys[i])};
        const auto share{tvrf::DecryptShare(decoded, i, seckeys[i], pubkey, context)};
        if (i == 2) {
            BOOST_CHECK(!share.has_value());
            BOOST_CHECK(std::all_of(decoded.blobs[i].begin(), decoded.blobs[i].end(), [](uint8_t b) { return b == 0; }));
            continue;
        }
        BOOST_REQUIRE(share.has_value());
        BOOST_CHECK(*share == dealing.shares[i]);
        // Another member, another slot, another context and a changed ciphertext all fail.
        const size_t other{(i + 1) % MEMBERS};
        BOOST_CHECK(!tvrf::DecryptShare(decoded, i, seckeys[other], Point::MulGen(seckeys[other]), context).has_value());
        BOOST_CHECK(!tvrf::DecryptShare(decoded, other, seckeys[i], pubkey, context).has_value());
        BOOST_CHECK(!tvrf::DecryptShare(decoded, i, seckeys[i], pubkey, MessageHash("other")).has_value());
        auto tampered{decoded};
        tampered.blobs[i][0] ^= 1;
        BOOST_CHECK(!tvrf::DecryptShare(tampered, i, seckeys[i], pubkey, context).has_value());
        tampered = decoded;
        tampered.blobs[i][63] ^= 1;
        BOOST_CHECK(!tvrf::DecryptShare(tampered, i, seckeys[i], pubkey, context).has_value());
        tampered = decoded;
        tampered.ephemeral = decoded.ephemeral.Double();
        BOOST_CHECK(!tvrf::DecryptShare(tampered, i, seckeys[i], pubkey, context).has_value());
    }
    BOOST_CHECK(!tvrf::DecryptShare(decoded, MEMBERS, seckeys[0], Point::MulGen(seckeys[0]), context).has_value());

    // Encoding bounds.
    const std::string hex{ToHex(encrypted)};
    BOOST_CHECK(Parses<tvrf::EncryptedShares>(hex));
    BOOST_CHECK(!Parses<tvrf::EncryptedShares>(hex.substr(0, hex.size() - 2)));
    BOOST_CHECK(!Parses<tvrf::EncryptedShares>(std::string(98, '0') + hex.substr(98)));
    BOOST_CHECK(!Parses<tvrf::EncryptedShares>(hex.substr(0, 98) + "fd9101" + std::string(128 * 401, '0')));
    BOOST_CHECK(Parses<tvrf::EncryptedShares>(hex.substr(0, 98) + "fd9001" + std::string(128 * 400, '0')));
}

BOOST_AUTO_TEST_SUITE_END()

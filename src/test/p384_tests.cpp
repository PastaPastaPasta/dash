// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <p384/p384.h>

#include <crypto/sha512.h>
#include <streams.h>
#include <test/data/wycheproof_ecdsa_secp384r1_sha384_p1363.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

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

std::string Hex(const Scalar& s) { return HexStr(s.ToBytes()); }
std::string Hex(const Point& p) { return HexStr(p.ToCompressed()); }

const std::string ORDER_HEX{"ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"};
const std::string ORDER_MINUS_ONE_HEX{"ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972"};
const std::string PRIME_HEX{"fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"};
const std::string GENERATOR_HEX{"03aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"};
} // namespace

BOOST_FIXTURE_TEST_SUITE(p384_tests, BasicTestingSetup)

// The expected values in the next three cases were computed with the independent Python
// implementation in test/functional/test_framework/p384.py.
BOOST_AUTO_TEST_CASE(scalar_arithmetic)
{
    struct Row { std::string a, b, product, sum, difference, inverse; };
    const std::vector<Row> rows{
    {"560d7e456bf26693ff108e431c11bae29f8a6a65116ff22d5c9d9223d0a7fb4a4b6fe7ab027627b064db56c7107fef6c", "11e1319d50ce81f3fcdd5b98aca530de93a163d17fa863a0c8dcde71bc7b86b6d0c01e2f8b9a6c0a3bab516ebdcc15da", "c7072ba694ce07e4eb7b8a1075b5f4c3e6be83b6b3e74d6263bb626dc7357a2815b04dafb0ee9a775f27f4490b29577a", "67eeafe2bcc0e887fbede9dbc8b6ebc1332bce36911855ce257a70958d2382011c3005da8e1093baa086a835ce4c0546", "442c4ca81b23e4a0023332aa6f6c8a040be9069391c78e8c93c0b3b2142c74937aafc97b76dbbba62930055852b3d992", "7d2530fb0f88bc04f5a6a728325f773268938b2afab6c00e40118045d43cd5eb44fa36eef1fc32d31292b0ea3e9a3e77"},
    {"4f2430a7ae267fd4f37ed3f20b8c677c59dee284d45d1b062751c421c9d5e41e3e666848d2781a594a38caa60ea6323d", "3d7e851b031e23173b21f97b5d149d46b293d6d90182ed5eb615472c03103398cc40e1ae5f07f623e0c61fd0fa591178", "f5534946b3e124c5ab87ac626c001d2588709e81f4ecf2483b9e33c07a635a202672546fe97c84ab1be59c8f5afe7227", "8ca2b5c2b144a2ec2ea0cd6d68a104c30c72b95dd5e00864dd670b4dcce617b70aa749f73180107d2afeea7708ff43b5", "11a5ab8cab085cbdb85cda76ae77ca35a74b0babd2da2da7713c7cf5c6c5b0857225869a737024356972aad5144d20c5", "5ef8d672704cb00c27a68469e58e5f27127afea40bdc6ca5403109cf32e4c5dfb176381d737b7f211c89046545d8f6cb"},
    {"8f147362a08f8946902188aa7e24ddd2839c3d85e2c4956ac13f1cf9842cdb924ae07fb7b40bd291c46125f7199acf0c", "ea2622898bce0c10b8f21de6fa00d096627d67ca298c649bd41f7e168a9a3dc82af330afbfea68bd8ff96e1687528299", "d2ac1b65763f2519b1fa78262eafe2f47a6ae6520693becc080f77d395afc5273d76296c74826752095f7db20e3dbf25", "793a95ec2c5d95574913a6917825ae68e619a5500c50fa06cdfb4d8e1a8feb7b1db9a2b52b4593d4676e7aa2d4282832", "a4ee50d914c17d35d72f6ac384240d3c211ed5bbb93830ceb482ec64edc9cba978075cba3cd2114f2153d14b5f0d75e6", "eeb1e0e542ed82e644e23e0812f06369f17cb34645cdef659598dfd2f1d33cb3214d0844a1fe6309beac4042aeec3a60"},
    };
    for (const auto& row : rows) {
        const Scalar a{ScalarFromHex(row.a)};
        const Scalar b{ScalarFromHex(row.b)};
        BOOST_CHECK_EQUAL(Hex(a * b), row.product);
        BOOST_CHECK_EQUAL(Hex(a + b), row.sum);
        BOOST_CHECK_EQUAL(Hex(a - b), row.difference);
        BOOST_CHECK_EQUAL(Hex(a.Inverse()), row.inverse);
        BOOST_CHECK(a * a.Inverse() == Scalar{1});
        BOOST_CHECK((a.Negate() + a).IsZero());
    }

    BOOST_CHECK(!Scalar::FromBytes(ParseHex(ORDER_HEX)).has_value());
    BOOST_CHECK(!Scalar::FromBytes(std::vector<uint8_t>(48, 0xff)).has_value());
    BOOST_CHECK(!Scalar::FromBytes(std::vector<uint8_t>(47, 0x01)).has_value());
    BOOST_CHECK(!Scalar::FromBytes(std::vector<uint8_t>(49, 0x00)).has_value());
    BOOST_CHECK(Scalar::FromBytes(std::vector<uint8_t>(48, 0x00))->IsZero());
    BOOST_CHECK((ScalarFromHex(ORDER_MINUS_ONE_HEX) + Scalar{1}).IsZero());
    BOOST_CHECK(Scalar{}.Inverse().IsZero());
    BOOST_CHECK(Scalar{7} * Scalar{6} == Scalar{42});

    struct WideRow { std::string wide, reduced; };
    const std::vector<WideRow> wide_rows{
    {"c5484e3557a768707f8aa330463170d54be5cf6e75c495613b59e28165ef093233f8609ec21ec4c0f3b3d8b193dfbabd9c56c3db1dfbece7da79e62601011867dc572bf4b2be5725", "66fa753a22a98509de75a11fa467945ca12ed9db42eaea8bff2ff9c82fc684af9edd1d5f7c79c6e438a0b1ff0fddb392"},
    {"fec429b5a27c44aed23ebc51db787e24a37ad8873f1e2cf1ecbab7c1cf75acc5bf63879b48ccc38cabdbdb8d74600395e65c136d94e9fe6cd00a6117cf90f845c78058c103f6d319", "2511920ccaf6fa0f068a071c0b54428624f1996442ab57bfc2b58cbc0ff7212858c029a6f2d095cea8498ea665fbe063"},
    {"72180169dc27a609cd85e08238059c73562197ebc7eec16b0391ec90d03ba8bdfe2820255cb1c377997228e9b830a62e1b5bcc8b02959a8de763da7ce787a4739bd7e8d00ea3c790", "1ccd030db2f352de24340be3bb831ad16f62874fd708b3a7918eb0a0e4d95f8104f86a1c149f8460b14540b5e611c17f"},
    {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "389cb27e0bc8d220a7e5f24db74f58851313e695333ad68cffffffffffffffffffffffffffffffffffffffffffffffff"},
    };
    for (const auto& row : wide_rows) {
        BOOST_CHECK_EQUAL(Hex(Scalar::FromWideBytes(ParseHex(row.wide))), row.reduced);
    }

    std::vector<Scalar> batch{Scalar{3}, Scalar{}, ScalarFromHex(rows[0].a), Scalar{1}, ScalarFromHex(ORDER_MINUS_ONE_HEX)};
    const std::vector<Scalar> originals{batch};
    p384::BatchInvert(batch);
    for (size_t i{0}; i < batch.size(); ++i) {
        BOOST_CHECK(batch[i] == originals[i].Inverse());
    }
    std::vector<Scalar> empty;
    p384::BatchInvert(empty);
}

BOOST_AUTO_TEST_CASE(scalar_multiplication)
{
    struct Row { std::string scalar, point; };
    const std::vector<Row> rows{
    {"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", "03aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"},
    {"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002", "0208d999057ba3d2d969260045c55b97f089025959a6f434d651d207d19fb96e9e4fe0e86ebe0e64f85b96a9c75295df61"},
    {"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003", "03077a41d4606ffa1464793c7e5fdc7d98cb9d3910202dcd06bea4f240d3566da6b408bbae5026580d02d7e5c70500c831"},
    {"ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972", "02aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"},
    {"465d0c478f2943c9e9ddb591823e4d35d5eb4349e64a0985fe4ac5b80f1ae10adbeca930bd6c6d1cd4dd54b9ed969aa3", "03a55af7e8930c5a78fc60ef2c92764112ecb0fa84fd10fa1d683f8debbb53a9277b7e2aadef568c41c170f291028e1dfc"},
    {"a6f3d2dffa0852360c880e24840addf076c791838da89c1e655c0477e1f687909df1d1c5ea73da0e0a42770c0f512f4e", "03f886e1d3e408c390eb626fa21490d783c02b259b08ac1b4c7fa297b1dcde2e9bb1ec7fa962565334eb8459ffa6f723d2"},
    {"800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "02e3e25cdb160208b6474e2b34d72bf586bba14f72c3f97f515a405d1429196e6673161b78ad80afe664ee504d4b161ab7"},
    {"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffff", "0387f848cc5b1f5b35f1f4b41f36c711fddff923476380b9bacd8f17aaef082f2e3cb013872310f24a9e91f5e697bc06f1"},
    };
    const Point generator{Point::Generator()};
    BOOST_CHECK_EQUAL(Hex(generator), GENERATOR_HEX);
    const p384::FixedBaseTable table{generator};
    for (const auto& row : rows) {
        const Scalar k{ScalarFromHex(row.scalar)};
        BOOST_CHECK_EQUAL(Hex(Point::MulGen(k)), row.point);
        BOOST_CHECK_EQUAL(Hex(generator.Mul(k)), row.point);
        BOOST_CHECK_EQUAL(Hex(table.MulVartime(k)), row.point);
        BOOST_CHECK_EQUAL(Hex(p384::FixedBaseTable::Generator().MulVartime(k)), row.point);
        BOOST_CHECK_EQUAL(Hex(p384::MultiMulVartime({&k, 1}, {&generator, 1})), row.point);
    }

    BOOST_CHECK(Point::MulGen(Scalar{}).IsIdentity());
    BOOST_CHECK(table.MulVartime(Scalar{}).IsIdentity());
    BOOST_CHECK((Point::MulGen(ScalarFromHex(ORDER_MINUS_ONE_HEX)) + generator).IsIdentity());
    BOOST_CHECK(generator.Double() == generator + generator);
    BOOST_CHECK((generator - generator).IsIdentity());
    BOOST_CHECK(Point{} + generator == generator);
    BOOST_CHECK(Point{} == Point{});
    BOOST_CHECK(!(Point{} == generator));
    BOOST_CHECK(Point{}.Double().IsIdentity());
    BOOST_CHECK(Point{}.Mul(Scalar{5}).IsIdentity());
}

BOOST_AUTO_TEST_CASE(multi_scalar_multiplication)
{
    struct Row { std::string scalar, point; };
    const std::vector<Row> rows{
    {"65e641d1c865f0159a33fc194d3c05448c72f9a960f733460e5ee8df0dba0a070b5f8ac7d839225b5d35ac328bddd0c4", "030fe82784f84d870838273dc7705566e0e4aa1710456b0bb6b28114099165c141ec1f4dabd19a5ddfacd45d7df4b9b10e"},
    {"470a5f87d82a3575881296af8691caff9ab4a0c0d44b0a74b3b23ff31960bfac306bdccbb0038d0504e9e8c754bd1e0a", "03568a9719ee3ec94372dfa6c78dcdf7b15b9b4773a49d794338cbaf9b109744d55753acf46d5c0586470fdb541bb10c57"},
    {"1cd4acdbb2c54d800ca48b9d3f8f4f7b4d835111f6bcc88b7e318e6b059bf205c76a2e28d08be330bdaaa7552fc0a16b", "02426e1c9e0de844c931c3b06aed5ae022b75721804c93f512fc1fdbc2bd9ba690d01ccc74bff4042aeecbcaeaddcc7759"},
    {"79e835e29479e282625a6e836d312ccd3da27872d16fe27af848dc1509e100a4fe7ed33a3bd87f31194bcb6b052a4a80", "02085d0ac64af1da17c1ace6c957e7deb6a6275d2962dfeed59c6acfc5b050b93db05d7f97eb9295b1db0058326b8cd8af"},
    {"c393aae693303493493cabcaf6c88bac522645dbced9ea8b9ba65098797730e93e088015242ce436afb71dbb099b64d5", "03ce8175735cb2a938ae1a99140a697f39508b7aee0d80d384f34a8507827899a250635c04d135072ec1dc23780758c72d"},
    };
    std::vector<Scalar> scalars;
    std::vector<Point> points;
    for (const auto& row : rows) {
        scalars.push_back(ScalarFromHex(row.scalar));
        points.push_back(PointFromHex(row.point));
    }
    const std::string expected{"026bee9393a3a2bf1d58852b0e4838f8b71f9df6f1153d04637915f82c6da0f120346779a57e48e60a2e11fc3a7cfc3a7d"};
    BOOST_CHECK_EQUAL(Hex(p384::MultiMulVartime(scalars, points)), expected);

    Point naive;
    for (size_t i{0}; i < scalars.size(); ++i) naive = naive + points[i].Mul(scalars[i]);
    BOOST_CHECK_EQUAL(Hex(naive), expected);

    // Zero scalars and identity points contribute nothing.
    scalars.push_back(Scalar{});
    points.push_back(Point::Generator());
    scalars.push_back(Scalar{9});
    points.push_back(Point{});
    BOOST_CHECK_EQUAL(Hex(p384::MultiMulVartime(scalars, points)), expected);

    BOOST_CHECK(p384::MultiMulVartime({}, {}).IsIdentity());

    // Opposite terms cancel to the identity.
    const std::vector<Scalar> cancel_scalars{Scalar{5}, Scalar{5}.Negate()};
    const std::vector<Point> cancel_points{points[0], points[0]};
    BOOST_CHECK(p384::MultiMulVartime(cancel_scalars, cancel_points).IsIdentity());

    // The largest scalar exercises the carry out of the top limb of the signed-digit form.
    const Scalar top{ScalarFromHex(ORDER_MINUS_ONE_HEX)};
    BOOST_CHECK(p384::MultiMulVartime({&top, 1}, {&points[0], 1}) == points[0].Negate());
}

BOOST_AUTO_TEST_CASE(point_encoding)
{
    const Point generator{Point::Generator()};
    BOOST_CHECK(PointFromHex(GENERATOR_HEX) == generator);

    // The other sign byte gives the negation.
    BOOST_CHECK(PointFromHex("02" + GENERATOR_HEX.substr(2)) == generator.Negate());

    DataStream ss{};
    ss << generator;
    BOOST_CHECK_EQUAL(ss.size(), p384::POINT_SIZE);
    Point decoded;
    ss >> decoded;
    BOOST_CHECK(decoded == generator);

    const auto rejects = [](const std::string& hex) { return !Point::FromCompressed(ParseHex(hex)).has_value(); };
    // The identity: SEC1's single zero byte, and the 49 zero bytes ToCompressed gives for it.
    BOOST_CHECK(rejects("00"));
    BOOST_CHECK(rejects(std::string(98, '0')));
    BOOST_CHECK_EQUAL(HexStr(Point{}.ToCompressed()), std::string(98, '0'));
    BOOST_CHECK(!Point{}.ToRaw().has_value());
    // Uncompressed and hybrid prefixes, wrong lengths.
    BOOST_CHECK(rejects("04" + GENERATOR_HEX.substr(2)));
    BOOST_CHECK(rejects("06" + GENERATOR_HEX.substr(2)));
    BOOST_CHECK(rejects(GENERATOR_HEX.substr(0, 96)));
    BOOST_CHECK(rejects(GENERATOR_HEX + "00"));
    // x = p is not reduced; x = p - 1 would need a square root of b - 2... which is not a square here.
    BOOST_CHECK(rejects("02" + PRIME_HEX));
    BOOST_CHECK(rejects("03" + std::string(96, 'f')));
    // x = 0 is on the curve (b is a square), x = 1 is not.
    BOOST_CHECK(!rejects("02" + std::string(96, '0')));
    BOOST_CHECK(rejects("02" + std::string(95, '0') + "1"));

    DataStream bad{ParseHex("02" + std::string(95, '0') + "1")};
    BOOST_CHECK_THROW(bad >> decoded, std::ios_base::failure);
    DataStream bad_scalar{ParseHex(ORDER_HEX)};
    Scalar scalar;
    BOOST_CHECK_THROW(bad_scalar >> scalar, std::ios_base::failure);
    DataStream good_scalar{ParseHex(ORDER_MINUS_ONE_HEX)};
    good_scalar >> scalar;
    BOOST_CHECK_EQUAL(Hex(scalar), ORDER_MINUS_ONE_HEX);
}

// RFC 9380 appendix J.2.1, suite P384_XMD:SHA-384_SSWU_RO_.
BOOST_AUTO_TEST_CASE(hash_to_curve_rfc9380)
{
    const std::string dst{"QUUX-V01-CS02-with-P384_XMD:SHA-384_SSWU_RO_"};
    struct Row { std::string msg, u0, u1, x, y; };
    const std::vector<Row> rows{
        {std::string{""},
         "25c8d7dc1acd4ee617766693f7f8829396065d1b447eedb155871feffd9c6653279ac7e5c46edb7010a0e4ff64c9f3b4",
         "59428be4ed69131df59a0c6a8e188d2d4ece3f1b2a3a02602962b47efa4d7905945b1e2cc80b36aa35c99451073521ac",
         "eb9fe1b4f4e14e7140803c1d99d0a93cd823d2b024040f9c067a8eca1f5a2eeac9ad604973527a356f3fa3aeff0e4d83",
         "0c21708cff382b7f4643c07b105c2eaec2cead93a917d825601e63c8f21f6abd9abc22c93c2bed6f235954b25048bb1a"},
        {std::string{"abc"},
         "53350214cb6bef0b51abb791b1c4209a2b4c16a0c67e1ab1401017fad774cd3b3f9a8bcdf7f6229dd8dd5a075cb149a0",
         "c0473083898f63e03f26f14877a2407bd60c75ad491e7d26cbc6cc5ce815654075ec6b6898c7a41d74ceaf720a10c02e",
         "e02fc1a5f44a7519419dd314e29863f30df55a514da2d655775a81d413003c4d4e7fd59af0826dfaad4200ac6f60abe1",
         "01f638d04d98677d65bef99aef1a12a70a4cbb9270ec55248c04530d8bc1f8f90f8a6a859a7c1f1ddccedf8f96d675f6"},
        {std::string{"abcdef0123456789"},
         "aab7fb87238cf6b2ab56cdcca7e028959bb2ea599d34f68484139dde85ec6548a6e48771d17956421bdb7790598ea52e",
         "26e8d833552d7844d167833ca5a87c35bcfaa5a0d86023479fb28e5cd6075c18b168bf1f5d2a0ea146d057971336d8d1",
         "bdecc1c1d870624965f19505be50459d363c71a699a496ab672f9a5d6b78676400926fbceee6fcd1780fe86e62b2aa89",
         "57cf1f99b5ee00f3c201139b3bfe4dd30a653193778d89a0accc5e0f47e46e4e4b85a0595da29c9494c1814acafe183c"},
        {std::string{"q128_"} + std::string(128, 'q'),
         "04c00051b0de6e726d228c85bf243bf5f4789efb512b22b498cde3821db9da667199b74bd5a09a79583c6d353a3bb41c",
         "97580f218255f899f9204db64cd15e6a312cb4d8182375d1e5157c8f80f41d6a1a4b77fb1ded9dce56c32058b8d5202b",
         "03c3a9f401b78c6c36a52f07eeee0ec1289f178adf78448f43a3850e0456f5dd7f7633dd31676d990eda32882ab486c0",
         "cc183d0d7bdfd0a3af05f50e16a3f2de4abbc523215bf57c848d5ea662482b8c1f43dc453a93b94a8026db58f3f5d878"},
        {std::string{"a512_"} + std::string(512, 'a'),
         "480cb3ac2c389db7f9dac9c396d2647ae946db844598971c26d1afd53912a1491199c0a5902811e4b809c26fcd37a014",
         "d28435eb34680e148bf3908536e42231cba9e1f73ae2c6902a222a89db5c49c97db2f8fa4d4cd6e424b17ac60bdb9bb6",
         "7b18d210b1f090ac701f65f606f6ca18fb8d081e3bc6cbd937c5604325f1cdea4c15c10a54ef303aabf2ea58bd9947a4",
         "ea857285a33abb516732915c353c75c576bf82ccc96adb63c094dde580021eddeafd91f8c0bfee6f636528f3d0c47fd2"},
    };
    BOOST_CHECK_EQUAL(rows[3].msg.size(), 133U);
    BOOST_CHECK_EQUAL(rows[4].msg.size(), 517U);
    for (const auto& row : rows) {
        const auto u{p384::HashToFieldForTest(MakeUCharSpan(row.msg), MakeUCharSpan(dst))};
        BOOST_CHECK_EQUAL(HexStr(u[0]), row.u0);
        BOOST_CHECK_EQUAL(HexStr(u[1]), row.u1);
        const Point point{p384::HashToCurve(MakeUCharSpan(row.msg), MakeUCharSpan(dst))};
        const auto raw{point.ToRaw()};
        BOOST_REQUIRE(raw.has_value());
        BOOST_CHECK_EQUAL(HexStr(*raw), row.x + row.y);
    }
}

// RFC 6979 appendix A.2.6: with the nonce the RFC lists, ECDSA is deterministic.
BOOST_AUTO_TEST_CASE(ecdsa_rfc6979)
{
    const auto seckey{ParseHex("6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5")};
    const std::string pubkey_hex{"ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13"
                                 "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720"};
    const auto pubkey{Point::MulGen(*Scalar::FromBytes(seckey)).ToRaw()};
    BOOST_REQUIRE(pubkey.has_value());
    BOOST_CHECK_EQUAL(HexStr(*pubkey), pubkey_hex);

    struct Row { std::string msg, nonce, r, s; };
    const std::vector<Row> rows{
        {"sample",
         "94ed910d1a099dad3254e9242ae85abde4ba15168eaf0ca87a555fd56d10fbca2907e3e83ba95368623b8c4686915cf9",
         "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46",
         "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8"},
        {"test",
         "015ee46a5bf88773ed9123a5ab0807962d193719503c527b031b4c2d225092ada71f4a459bc0da98adb95837db8312ea",
         "8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb0542a7f0812998da8f1dd3ca3cf023db",
         "ddd0760448d42d8a43af45af836fce4de8be06b485e9b61b827c2f13173923e06a739f040649a667bf3b828246baa5a5"},
    };
    for (const auto& row : rows) {
        uint8_t digest[CSHA384::OUTPUT_SIZE];
        CSHA384().Write(UCharCast(row.msg.data()), row.msg.size()).Finalize(digest);
        uint8_t sig[96];
        BOOST_REQUIRE(dash_p384_ecdsa_sign(sig, digest, seckey.data(), ParseHex(row.nonce).data()));
        BOOST_CHECK_EQUAL(HexStr(sig), row.r + row.s);
        BOOST_CHECK(dash_p384_ecdsa_verify(digest, pubkey->data(), sig));
        sig[95] ^= 1;
        BOOST_CHECK(!dash_p384_ecdsa_verify(digest, pubkey->data(), sig));
    }

    // A zero or out-of-range key or nonce is refused.
    const uint8_t digest[48]{};
    uint8_t sig[96];
    const std::vector<uint8_t> zero(48, 0);
    BOOST_CHECK(!dash_p384_ecdsa_sign(sig, digest, zero.data(), seckey.data()));
    BOOST_CHECK(!dash_p384_ecdsa_sign(sig, digest, seckey.data(), zero.data()));
    BOOST_CHECK(!dash_p384_ecdsa_sign(sig, digest, ParseHex(ORDER_HEX).data(), seckey.data()));
}

// Project Wycheproof, testvectors_v1/ecdsa_secp384r1_sha384_p1363_test.json, reduced to
// [tcId, public key x || y, message, signature r || s, valid].
BOOST_AUTO_TEST_CASE(ecdsa_wycheproof)
{
    const UniValue tests{read_json(json_tests::wycheproof_ecdsa_secp384r1_sha384_p1363)};
    BOOST_CHECK_EQUAL(tests.size(), 280U);
    size_t valid_count{0};
    for (size_t i{0}; i < tests.size(); ++i) {
        const UniValue& test{tests[i]};
        const auto pubkey{ParseHex(test[1].get_str())};
        const auto msg{ParseHex(test[2].get_str())};
        const auto sig{ParseHex(test[3].get_str())};
        const bool expected{test[4].get_bool()};
        BOOST_REQUIRE_EQUAL(pubkey.size(), 96U);
        uint8_t digest[CSHA384::OUTPUT_SIZE];
        CSHA384().Write(msg.data(), msg.size()).Finalize(digest);
        // The interface takes exactly 96 bytes; any other length is not a signature.
        const bool result{sig.size() == 96 && dash_p384_ecdsa_verify(digest, pubkey.data(), sig.data())};
        BOOST_CHECK_MESSAGE(result == expected, "Wycheproof tcId " << test[0].getInt<int>());
        valid_count += result;
    }
    BOOST_CHECK_EQUAL(valid_count, 193U);
}

BOOST_AUTO_TEST_SUITE_END()

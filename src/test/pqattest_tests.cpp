// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainlock/chainlock.h>
#include <chainlock/clsig.h>
#include <chainparams.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <evo/cbtx.h>
#include <evo/deterministicmns.h>
#include <evo/dmnstate.h>
#include <evo/evochainstate.h>
#include <evo/evodb.h>
#include <evo/netinfo.h>
#include <evo/simplifiedmns.h>
#include <evo/smldiff.h>
#include <hash.h>
#include <net.h>
#include <node/protocol_version.h>
#include <pqattest/attkey.h>
#include <pqattest/certificate.h>
#include <pqattest/deployment.h>
#include <pqattest/keystore.h>
#include <pqattest/manager.h>
#include <pqattest/params.h>
#include <pqattest/protx.h>
#include <pqattest/protx_check.h>
#include <pqattest/quorum.h>
#include <pqattest/registration.h>
#include <primitives/transaction.h>
#include <protocol_ser_params.h>
#include <script/script.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>
#include <util/fs.h>
#include <util/string.h>
#include <validation.h>
#include <versionbits.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <memory>
#include <set>
#include <string>
#include <vector>

using namespace pqattest;

namespace {
constexpr int XMSS_TEST_HEIGHT{10};
const uint256 CHAIN_ID{uint256S("c0ffee")};

uint256 TestHash(uint32_t n) { return (HashWriter{} << std::string{"pqattest_tests"} << n).GetHash(); }

struct TestKey {
    std::unique_ptr<SigningKey> signer;
    CAttestationKey registered;
};

TestKey MakeKey(const fs::path& root, Scheme scheme, int index, int32_t start_height = 0)
{
    const SecureVector seed(SigningKey::SeedSize(scheme), static_cast<uint8_t>(index + 1));
    std::string error;
    auto signer{SigningKey::GenerateFromSeed(root / fs::u8path(strprintf("key-%d-%d", static_cast<int>(scheme), index)),
                                             scheme, XMSS_TEST_HEIGHT, {CHAIN_ID, scheme == Scheme::XMSS ? start_height : 0},
                                             seed, /*threads=*/2, error)};
    BOOST_REQUIRE_MESSAGE(signer, error);
    CAttestationKey registered{signer->Registered()};
    BOOST_REQUIRE(registered.IsBoundTo(CHAIN_ID));
    return {std::move(signer), std::move(registered)};
}

std::vector<uint8_t> Attest(TestKey& key, int32_t height, const uint256& block_hash)
{
    std::vector<uint8_t> sig;
    BOOST_REQUIRE_EQUAL(SignErrorString(key.signer->SignAttestation(key.registered, height, block_hash, sig)), "ok");
    return sig;
}

//! Bytes with the shape of a Scheme::XMSS public key of a tree height
std::vector<uint8_t> XmssShapedKey(int height, uint8_t fill = 0x22)
{
    std::vector<uint8_t> pub(XMSS_SCHEME_PUBKEY_SIZE, fill);
    pub[0] = pub[1] = pub[2] = 0;
    pub[3] = static_cast<uint8_t>(*xmss::OidForHeight(height));
    return pub;
}

Quorum MakeQuorum(const Consensus::PQQuorumParams& params, Scheme scheme, int cycle_height, const std::vector<TestKey>& keys)
{
    Quorum quorum;
    quorum.params = params;
    quorum.scheme = static_cast<uint8_t>(scheme);
    quorum.cycleHeight = cycle_height;
    for (size_t i = 0; i < keys.size(); ++i) {
        auto dmn{std::make_shared<CDeterministicMN>(i)};
        dmn->proTxHash = TestHash(1000 + i);
        dmn->pdmnState = std::make_shared<CDeterministicMNState>();
        quorum.members.push_back({dmn, std::make_shared<const CAttestationKey>(keys[i].registered)});
    }
    return quorum;
}

CChainLockCert MakeCert(const Quorum& quorum, std::vector<TestKey>& keys, const std::vector<int>& signer_indexes,
                        int32_t height, const uint256& block_hash)
{
    CChainLockCert cert;
    cert.scheme = quorum.scheme;
    cert.nHeight = height;
    cert.blockHash = block_hash;
    cert.signers.assign(quorum.members.size(), false);
    for (const int index : signer_indexes) {
        cert.signers[index] = true;
        cert.sigs.push_back(Attest(keys[index], height, block_hash));
    }
    return cert;
}

template <typename T>
std::vector<uint8_t> Ser(const T& obj)
{
    DataStream stream{};
    stream << obj;
    const auto bytes{MakeUCharSpan(stream)};
    return {bytes.begin(), bytes.end()};
}

template <typename T>
bool Deserializes(Span<const uint8_t> bytes)
{
    try {
        DataStream stream{bytes};
        T obj;
        stream >> obj;
        return stream.empty();
    } catch (const std::ios_base::failure&) {
        return false;
    }
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pqattest_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(attestation_key_rules)
{
    const std::vector<uint8_t> mldsa_pub(mldsa65::PUBKEY_SIZE, 0x11);
    BOOST_CHECK(CAttestationKey(1, 0, mldsa_pub).IsWellFormed());
    BOOST_CHECK(!CAttestationKey(1, 1, mldsa_pub).IsWellFormed());
    BOOST_CHECK(!CAttestationKey(1, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE - 1, 0x11)).IsWellFormed());
    BOOST_CHECK(!CAttestationKey(0, 0, mldsa_pub).IsWellFormed());
    BOOST_CHECK(!CAttestationKey(3, 0, mldsa_pub).IsWellFormed());
    BOOST_CHECK(!CAttestationKey().IsWellFormed());
    BOOST_CHECK(CAttestationKey().IsNull());

    const CAttestationKey mldsa{1, 0, mldsa_pub};
    BOOST_CHECK(!mldsa.XmssHeight());
    BOOST_CHECK_EQUAL(mldsa.SignatureSize(), mldsa65::SIG_SIZE);
    BOOST_CHECK(mldsa.CoversHeights(0, std::numeric_limits<int>::max()));
    BOOST_CHECK(!mldsa.LeafForHeight(5));

    for (const int height : {10, 16, 20}) {
        std::vector<uint8_t> pub{XmssShapedKey(height)};
        const CAttestationKey key{2, 1000, pub};
        BOOST_REQUIRE(key.IsWellFormed());
        BOOST_CHECK_EQUAL(*key.XmssHeight(), height);
        BOOST_CHECK_EQUAL(key.SignatureSize(), xmss::SigSize(height));
        // Every leaf stands for a block height: none is set aside for anything else
        const int64_t heights{int64_t{1} << height};
        BOOST_CHECK_EQUAL(key.LastHeight(), 1000 + heights - 1);
        BOOST_CHECK(!key.LeafForHeight(999));
        BOOST_CHECK_EQUAL(*key.LeafForHeight(1000), 0U);
        BOOST_CHECK_EQUAL(*key.LeafForHeight(static_cast<int>(key.LastHeight())), (uint32_t{1} << height) - 1);
        BOOST_CHECK(!key.LeafForHeight(static_cast<int>(key.LastHeight()) + 1));
        BOOST_CHECK(key.CoversHeights(1000, static_cast<int>(key.LastHeight())));
        BOOST_CHECK(!key.CoversHeights(999, 1000));
        BOOST_CHECK(!key.CoversHeights(1000, static_cast<int>(key.LastHeight()) + 1));

        BOOST_CHECK(!CAttestationKey(2, -1, pub).IsWellFormed());
        // The start height is where the key is used, not what the key is.
        BOOST_CHECK(CAttestationKey(2, 5, pub).GetId() == key.GetId());
        BOOST_CHECK(CAttestationKey(2, 5, pub) != key);
        // The RFC 8391 key alone, without the management key behind it, is not a key of the scheme
        BOOST_CHECK(!CAttestationKey(2, 1000, std::vector<uint8_t>(pub.begin(), pub.begin() + xmss::PUBKEY_SIZE)).IsWellFormed());
        pub.push_back(0);
        BOOST_CHECK(!CAttestationKey(2, 1000, pub).IsWellFormed());
        pub.pop_back();
        // Well-formed is not bound: the SEED of these bytes names no chain and no start height
        BOOST_CHECK(!key.IsBoundTo(CHAIN_ID));
        const uint256 seed{XmssPublicSeed(CHAIN_ID, 1000, XmssManagementPart(pub))};
        std::copy(seed.begin(), seed.end(), pub.begin() + xmss::OID_SIZE + xmss::HASH_SIZE);
        BOOST_CHECK(CAttestationKey(2, 1000, pub).IsBoundTo(CHAIN_ID));
        BOOST_CHECK(!CAttestationKey(2, 1001, pub).IsBoundTo(CHAIN_ID));
        BOOST_CHECK(!CAttestationKey(2, 1000, pub).IsBoundTo(TestHash(1)));
        pub[3] = 0x7f;
        BOOST_CHECK(!CAttestationKey(2, 1000, pub).IsWellFormed());
        BOOST_CHECK(!CAttestationKey(2, 1000, pub).IsBoundTo(CHAIN_ID));
    }
    // A stateless key has nothing to bind
    BOOST_CHECK(mldsa.IsBoundTo(CHAIN_ID) && mldsa.IsBoundTo(TestHash(1)));
    // A key near the end of the height range must not overflow.
    const CAttestationKey late{2, std::numeric_limits<int32_t>::max() - 5, XmssShapedKey(20)};
    BOOST_CHECK(late.IsWellFormed());
    BOOST_CHECK(late.CoversHeights(std::numeric_limits<int32_t>::max() - 5, std::numeric_limits<int32_t>::max()));
    BOOST_CHECK_EQUAL(*late.LeafForHeight(std::numeric_limits<int32_t>::max()), 5U);

    // The same bytes under another scheme are another key.
    BOOST_CHECK(CAttestationKey(1, 0, mldsa_pub).GetId() != CAttestationKey(2, 0, mldsa_pub).GetId());
}

BOOST_AUTO_TEST_CASE(attestation_key_serialization)
{
    const CAttestationKey mldsa{1, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, 0x11)};
    std::vector<uint8_t> xmss_pub(XMSS_SCHEME_PUBKEY_SIZE, 0x22);
    xmss_pub[0] = xmss_pub[1] = xmss_pub[2] = 0;
    xmss_pub[3] = 1;
    const CAttestationKey xmss_key{2, 77, xmss_pub};

    for (const auto& key : {mldsa, xmss_key}) {
        const auto bytes{Ser(key)};
        DataStream stream{bytes};
        CAttestationKey read;
        stream >> read;
        BOOST_CHECK(read == key);
        BOOST_CHECK(read.GetId() == key.GetId());
        for (size_t cut = 0; cut < bytes.size(); cut += 97) {
            BOOST_CHECK(!Deserializes<CAttestationKey>(Span{bytes}.first(cut)));
        }
    }
    // A public key longer than any scheme has is refused before it is read.
    DataStream oversized{};
    oversized << uint8_t{1} << int32_t{0};
    WriteCompactSize(oversized, MAX_PUBKEY_SIZE + 1);
    oversized << std::vector<uint8_t>(MAX_PUBKEY_SIZE + 1, 0);
    BOOST_CHECK(!Deserializes<CAttestationKey>(MakeUCharSpan(oversized)));
    DataStream huge{};
    huge << uint8_t{1} << int32_t{0};
    WriteCompactSize(huge, uint64_t{1} << 31);
    BOOST_CHECK(!Deserializes<CAttestationKey>(MakeUCharSpan(huge)));

    CAttestationKeySet set;
    BOOST_CHECK(set.empty());
    set.Set(xmss_key, 410);
    set.Set(mldsa, 400);
    BOOST_REQUIRE_EQUAL(set.size(), 2U);
    BOOST_CHECK_EQUAL(set.Keys()[0]->SchemeByte(), 1);
    BOOST_CHECK_EQUAL(set.Keys()[1]->SchemeByte(), 2);
    BOOST_CHECK(*set.Get(2) == xmss_key);
    BOOST_CHECK(set.Get(3) == nullptr);
    // A slot knows since when it holds its key
    BOOST_CHECK_EQUAL(set.SinceHeight(1), 400);
    BOOST_CHECK_EQUAL(set.SinceHeight(2), 410);
    BOOST_CHECK_EQUAL(set.SinceHeight(3), -1);
    const CAttestationKey replacement{2, 99, xmss_pub};
    set.Set(replacement, 420);
    BOOST_REQUIRE_EQUAL(set.size(), 2U);
    BOOST_CHECK(*set.Get(2) == replacement);
    BOOST_CHECK_EQUAL(set.SinceHeight(1), 400);
    BOOST_CHECK_EQUAL(set.SinceHeight(2), 420);

    const auto set_bytes{Ser(set)};
    DataStream stream{set_bytes};
    CAttestationKeySet read;
    stream >> read;
    BOOST_CHECK(read == set);
    BOOST_CHECK_EQUAL(read.SinceHeight(2), 420);
    // The same key in the same slot since another height is another state of the slot
    CAttestationKeySet later{set};
    later.Set(replacement, 421);
    BOOST_CHECK(later != set);
    later.Remove(2);
    BOOST_CHECK_EQUAL(later.size(), 1U);
    BOOST_CHECK_EQUAL(later.SinceHeight(2), -1);
    BOOST_CHECK_EQUAL(later.SinceHeight(1), 400);

    // One encoding per set: neither reordered, nor with a scheme twice, nor more than MAX_KEYS.
    DataStream reordered{};
    WriteCompactSize(reordered, 2);
    reordered << xmss_key << int32_t{1} << mldsa << int32_t{1};
    BOOST_CHECK(!Deserializes<CAttestationKeySet>(MakeUCharSpan(reordered)));
    DataStream repeated{};
    WriteCompactSize(repeated, 2);
    repeated << mldsa << int32_t{1} << mldsa << int32_t{1};
    BOOST_CHECK(!Deserializes<CAttestationKeySet>(MakeUCharSpan(repeated)));
    DataStream many{};
    WriteCompactSize(many, CAttestationKeySet::MAX_KEYS + 1);
    for (uint8_t scheme = 1; scheme <= CAttestationKeySet::MAX_KEYS + 1; ++scheme) {
        many << CAttestationKey{scheme, 0, {}};
    }
    BOOST_CHECK(!Deserializes<CAttestationKeySet>(MakeUCharSpan(many)));
}

BOOST_AUTO_TEST_CASE(signed_messages_are_domain_separated)
{
    const uint256 a{TestHash(1)}, b{TestHash(2)}, c{TestHash(3)};
    const CAttestationKey key{1, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, 0x11)};
    const CAttestationKey other_key{1, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, 0x12)};

    std::set<uint256> hashes;
    const auto distinct = [&](const uint256& hash) { BOOST_CHECK(hashes.insert(hash).second); };
    distinct(AttestationHash(a, 7, b));
    distinct(AttestationHash(c, 7, b));
    distinct(AttestationHash(a, 8, b));
    distinct(AttestationHash(a, 7, c));
    distinct(PopHash(a, b, key));
    distinct(PopHash(c, b, key));
    distinct(PopHash(a, c, key));
    distinct(PopHash(a, b, other_key));
    distinct(RotateHash(a, b, key.GetId(), 90, other_key, 500));
    distinct(RotateHash(c, b, key.GetId(), 90, other_key, 500));
    distinct(RotateHash(a, c, key.GetId(), 90, other_key, 500));
    distinct(RotateHash(a, b, other_key.GetId(), 90, other_key, 500));
    distinct(RotateHash(a, b, key.GetId(), 90, key, 500));
    // An authorisation by an attestation key is good until one height and for one thing
    distinct(RotateHash(a, b, key.GetId(), 90, other_key, 501));
    distinct(ExitHash(a, b, key.GetId(), 90, 500));
    distinct(ExitHash(c, b, key.GetId(), 90, 500));
    distinct(ExitHash(a, c, key.GetId(), 90, 500));
    distinct(ExitHash(a, b, other_key.GetId(), 90, 500));
    distinct(ExitHash(a, b, key.GetId(), 90, 501));
    // And for one tenure of the key in its slot: a key that comes back to a slot it left does
    // not answer for what it signed the time before
    distinct(RotateHash(a, b, key.GetId(), 91, other_key, 500));
    distinct(ExitHash(a, b, key.GetId(), 91, 500));
    distinct(DomainSignHash(a, "platform/vote", b, c));
    distinct(DomainSignHash(c, "platform/vote", b, c));
    distinct(DomainSignHash(a, "platform/votf", b, c));
    distinct(DomainSignHash(a, "platform/vote", c, c));
    distinct(DomainSignHash(a, "platform/vote", b, b));
    // A domain cannot be chosen so that it collides with the fixed messages.
    distinct(DomainSignHash(a, "DashPQCL/attest/v1", b, c));

    // The start height of an XMSS key decides its leaves, so both proofs bind it.
    std::vector<uint8_t> xmss_pub(XMSS_SCHEME_PUBKEY_SIZE, 0x22);
    xmss_pub[0] = xmss_pub[1] = xmss_pub[2] = 0;
    xmss_pub[3] = 1;
    distinct(PopHash(a, b, CAttestationKey{2, 100, xmss_pub}));
    distinct(PopHash(a, b, CAttestationKey{2, 101, xmss_pub}));
    distinct(RotateHash(a, b, key.GetId(), 90, CAttestationKey{2, 100, xmss_pub}, 500));
    distinct(RotateHash(a, b, key.GetId(), 90, CAttestationKey{2, 101, xmss_pub}, 500));

    BOOST_CHECK(ChainId(Params().GetConsensus()) == Params().GenesisBlock().GetHash());
    const auto regtest{CreateChainParams(ArgsManager{}, ChainType::REGTEST)};
    BOOST_CHECK(ChainId(regtest->GetConsensus()) == regtest->GenesisBlock().GetHash());
    BOOST_CHECK(ChainId(regtest->GetConsensus()) != ChainId(Params().GetConsensus()));
}

BOOST_AUTO_TEST_CASE(signature_rules_per_scheme)
{
    const fs::path root{m_args.GetDataDirBase() / "pqattest_signature_rules"};
    const uint256 block{TestHash(10)}, other_block{TestHash(11)};

    for (const Scheme scheme : {Scheme::MLDSA65, Scheme::XMSS}) {
        TestKey key{MakeKey(root, scheme, 0, /*start_height=*/500)};
        const auto sig{Attest(key, 600, block)};
        BOOST_CHECK_EQUAL(sig.size(), key.registered.SignatureSize());
        BOOST_CHECK(VerifyAttestation(key.registered, CHAIN_ID, 600, block, sig));
        BOOST_CHECK(!VerifyAttestation(key.registered, CHAIN_ID, 601, block, sig));
        BOOST_CHECK(!VerifyAttestation(key.registered, CHAIN_ID, 600, other_block, sig));
        BOOST_CHECK(!VerifyAttestation(key.registered, TestHash(12), 600, block, sig));
        BOOST_CHECK_EQUAL(key.registered.StartHeight(), scheme == Scheme::XMSS ? 500 : 0);
        auto bad{sig};
        bad.back() ^= 1;
        BOOST_CHECK(!VerifyAttestation(key.registered, CHAIN_ID, 600, block, bad));
        bad = sig;
        bad.pop_back();
        BOOST_CHECK(!VerifyAttestation(key.registered, CHAIN_ID, 600, block, bad));
        BOOST_CHECK(!VerifyAttestation(key.registered, CHAIN_ID, 600, block, {}));

        // An attestation is not a management or a domain signature, and the reverse.
        const uint256 attest_msg{AttestationHash(CHAIN_ID, 600, block)};
        BOOST_CHECK(!VerifyDomainSignature(key.registered, DomainSignHash(CHAIN_ID, "x", attest_msg, attest_msg), sig));
        const uint256 pop{PopHash(CHAIN_ID, TestHash(13), key.registered)};
        std::vector<uint8_t> pop_sig;
        BOOST_REQUIRE(key.signer->SignManagement(pop, pop_sig) == SignError::OK);
        BOOST_CHECK_EQUAL(pop_sig.size(), ManagementSignatureSize(scheme));
        BOOST_CHECK(VerifyManagement(key.registered, pop, pop_sig));
        BOOST_CHECK(!VerifyManagement(key.registered, PopHash(CHAIN_ID, TestHash(14), key.registered), pop_sig));

        const uint256 domain_msg{DomainSignHash(CHAIN_ID, "platform/vote", TestHash(15), TestHash(16))};
        std::vector<uint8_t> domain_sig;
        if (scheme == Scheme::MLDSA65) {
            BOOST_REQUIRE(key.signer->SignDomain(domain_msg, domain_sig) == SignError::OK);
            BOOST_CHECK(VerifyDomainSignature(key.registered, domain_msg, domain_sig));
            BOOST_CHECK(!VerifyDomainSignature(key.registered, attest_msg, domain_sig));
        } else {
            BOOST_CHECK(key.signer->SignDomain(domain_msg, domain_sig) == SignError::UNSUPPORTED);
            BOOST_CHECK(!VerifyDomainSignature(key.registered, attest_msg, sig));

            // The leaf is part of the statement: the same key registered from another start
            // height binds this signature's leaf to another block height.
            const CAttestationKey shifted{2, 499, key.registered.PubKey()};
            BOOST_CHECK(!VerifyAttestation(shifted, CHAIN_ID, 600, block, sig));
            BOOST_CHECK_EQUAL(*xmss::LeafIndex(sig), *key.registered.LeafForHeight(600));
            BOOST_CHECK_EQUAL(*xmss::LeafIndex(sig), 100U);
            // The XMSS key attests and does nothing else; the management key does the rest and
            // cannot attest.
            BOOST_CHECK(xmss::Verify(XmssAttestationPart(key.registered.PubKey()), Span{attest_msg.begin(), 32}, sig));
            BOOST_CHECK(!VerifyManagement(key.registered, attest_msg, sig));
            BOOST_CHECK_EQUAL(pop_sig.size(), slhdsa::SIG_SIZE);
            BOOST_CHECK(!VerifyAttestation(key.registered, CHAIN_ID, 600, block, pop_sig));
            std::vector<uint8_t> management_attest;
            BOOST_REQUIRE(key.signer->SignManagement(attest_msg, management_attest) == SignError::OK);
            BOOST_CHECK(!VerifyAttestation(key.registered, CHAIN_ID, 600, block, management_attest));
        }
    }
}

BOOST_AUTO_TEST_CASE(certificate_serialization)
{
    CChainLockCert cert;
    cert.scheme = 2;
    cert.nHeight = 123456;
    cert.blockHash = TestHash(20);
    cert.signers = {true, false, true, true, false, false, false, false, true};
    cert.sigs = {std::vector<uint8_t>(2500, 1), std::vector<uint8_t>(2500, 2), std::vector<uint8_t>(2500, 3),
                 std::vector<uint8_t>(2500, 4)};
    const auto bytes{Ser(cert)};
    BOOST_CHECK_EQUAL(bytes.size(), 1U + 1 + 4 + 32 + 1 + 2 + 4 * (3 + 2500));
    BOOST_CHECK_LE(bytes.size(), MaxCertificateSize(9));
    BOOST_CHECK_EQUAL(bytes[38], 9);
    BOOST_CHECK_EQUAL(bytes[39], 0x0d);
    BOOST_CHECK_EQUAL(bytes[40], 0x01);

    DataStream stream{bytes};
    CChainLockCert read;
    stream >> read;
    BOOST_CHECK(stream.empty());
    BOOST_CHECK(read.GetHash() == cert.GetHash());
    BOOST_CHECK(read.signers == cert.signers);
    BOOST_CHECK(read.sigs == cert.sigs);
    BOOST_CHECK_EQUAL(read.CountSigners(), 4U);

    for (size_t cut = 0; cut < bytes.size(); cut += 61) {
        BOOST_CHECK(!Deserializes<CChainLockCert>(Span{bytes}.first(cut)));
    }
    BOOST_CHECK(!Deserializes<CChainLockCert>(Span{bytes}.first(bytes.size() - 1)));
    auto trailing{bytes};
    trailing.push_back(0);
    BOOST_CHECK(!Deserializes<CChainLockCert>(trailing));

    auto mutated{bytes};
    mutated[0] = 2; // unknown version
    BOOST_CHECK(!Deserializes<CChainLockCert>(mutated));
    mutated = bytes;
    mutated[40] = 0x03; // a signer bit beyond the member count
    BOOST_CHECK(!Deserializes<CChainLockCert>(mutated));
    mutated = bytes;
    mutated[40] = 0x00; // one signer less than signatures follow
    BOOST_CHECK(!Deserializes<CChainLockCert>(mutated));

    // Neither the member count nor a signature length can make the reader allocate much.
    DataStream too_many{};
    too_many << uint8_t{1} << uint8_t{2} << int32_t{1} << uint256{};
    WriteCompactSize(too_many, Consensus::MAX_PQ_QUORUM_SIZE + 1);
    too_many << std::vector<uint8_t>(64, 0);
    BOOST_CHECK(!Deserializes<CChainLockCert>(MakeUCharSpan(too_many)));
    DataStream long_sig{};
    long_sig << uint8_t{1} << uint8_t{2} << int32_t{1} << uint256{};
    WriteCompactSize(long_sig, 1);
    long_sig << uint8_t{1};
    WriteCompactSize(long_sig, MAX_SIGNATURE_SIZE + 1);
    long_sig << std::vector<uint8_t>(MAX_SIGNATURE_SIZE + 1, 0);
    BOOST_CHECK(!Deserializes<CChainLockCert>(MakeUCharSpan(long_sig)));

    // The largest certificate a quorum of the largest size can have fits the bound.
    CChainLockCert full;
    full.scheme = 1;
    full.signers.assign(Consensus::MAX_PQ_QUORUM_SIZE, true);
    full.sigs.assign(Consensus::MAX_PQ_QUORUM_SIZE, std::vector<uint8_t>(MAX_SIGNATURE_SIZE, 0));
    BOOST_CHECK_LE(::GetSerializeSize(full), MaxCertificateSize(Consensus::MAX_PQ_QUORUM_SIZE));
    BOOST_CHECK_LT(MaxCertificateSize(Consensus::MAX_PQ_QUORUM_SIZE), size_t{MAX_PROTOCOL_MESSAGE_LENGTH});

    CAttestation attestation;
    attestation.nHeight = 9;
    attestation.blockHash = TestHash(21);
    attestation.proTxHash = TestHash(22);
    attestation.scheme = 1;
    attestation.vchSig.assign(mldsa65::SIG_SIZE, 7);
    const auto att_bytes{Ser(attestation)};
    BOOST_CHECK_EQUAL(att_bytes.size(), 4U + 32 + 32 + 1 + 3 + mldsa65::SIG_SIZE);
    BOOST_CHECK(Deserializes<CAttestation>(att_bytes));
    BOOST_CHECK(!Deserializes<CAttestation>(Span{att_bytes}.first(att_bytes.size() - 1)));
    DataStream long_att{};
    long_att << int32_t{9} << uint256{} << uint256{} << uint8_t{1};
    WriteCompactSize(long_att, MAX_SIGNATURE_SIZE + 1);
    long_att << std::vector<uint8_t>(MAX_SIGNATURE_SIZE + 1, 0);
    BOOST_CHECK(!Deserializes<CAttestation>(MakeUCharSpan(long_att)));
}

BOOST_AUTO_TEST_CASE(certificate_verification)
{
    const fs::path root{m_args.GetDataDirBase() / "pqattest_certificate"};
    const Consensus::PQQuorumParams params{Consensus::LLMQType::LLMQ_PQ_TEST,
                                           "test",
                                           /*size=*/5,
                                           /*threshold=*/4,
                                           /*cycleLength=*/8,
                                           4,
                                           false};
    const uint256 block{TestHash(30)};
    constexpr int CYCLE{704};
    constexpr int HEIGHT{706};

    for (const Scheme scheme : {Scheme::MLDSA65, Scheme::XMSS}) {
        std::vector<TestKey> keys;
        for (int i = 0; i < params.size; ++i)
            keys.push_back(MakeKey(root, scheme, i, /*start_height=*/700));
        const Quorum quorum{MakeQuorum(params, scheme, CYCLE, keys)};
        const auto verify = [&](const CChainLockCert& cert) {
            return CertErrorString(VerifyCertificate(cert, quorum, CHAIN_ID));
        };

        const CChainLockCert good{MakeCert(quorum, keys, {0, 1, 3, 4}, HEIGHT, block)};
        BOOST_CHECK_EQUAL(verify(good), "ok");
        BOOST_CHECK_EQUAL(verify(MakeCert(quorum, keys, {0, 1, 2, 3, 4}, HEIGHT, block)), "ok");
        BOOST_CHECK_EQUAL(verify(MakeCert(quorum, keys, {0, 1, 3}, HEIGHT, block)), "below-threshold");
        BOOST_CHECK_EQUAL(verify(MakeCert(quorum, keys, {}, HEIGHT, block)), "below-threshold");

        // Round trip through the wire format
        {
            const auto bytes{Ser(good)};
            DataStream stream{bytes};
            CChainLockCert read;
            stream >> read;
            BOOST_CHECK_EQUAL(verify(read), "ok");
        }

        CChainLockCert cert{good};
        cert.scheme = scheme == Scheme::XMSS ? 1 : 2;
        BOOST_CHECK_EQUAL(verify(cert), "wrong-scheme");
        cert = good;
        cert.nHeight = CYCLE - 1;
        BOOST_CHECK_EQUAL(verify(cert), "wrong-cycle");
        cert.nHeight = CYCLE + params.cycleLength;
        BOOST_CHECK_EQUAL(verify(cert), "wrong-cycle");
        // Another height of the same cycle, or another block: the signatures are for neither.
        cert = good;
        cert.nHeight = HEIGHT + 1;
        BOOST_CHECK_EQUAL(verify(cert), "bad-signature");
        cert = good;
        cert.blockHash = TestHash(31);
        BOOST_CHECK_EQUAL(verify(cert), "bad-signature");
        BOOST_CHECK_EQUAL(CertErrorString(VerifyCertificate(good, quorum, TestHash(32))), "bad-signature");

        cert = good;
        cert.signers.push_back(false);
        BOOST_CHECK_EQUAL(verify(cert), "malformed");
        cert = good;
        cert.signers.pop_back();
        BOOST_CHECK_EQUAL(verify(cert), "malformed");
        cert = good;
        cert.sigs.pop_back();
        BOOST_CHECK_EQUAL(verify(cert), "malformed");
        cert = good;
        cert.sigs.push_back(cert.sigs.back());
        BOOST_CHECK_EQUAL(verify(cert), "malformed");

        // The bits say who signed: the same signatures claimed for other members are invalid.
        cert = good;
        cert.signers = {true, true, true, true, false};
        BOOST_CHECK_EQUAL(verify(cert), "bad-signature");
        cert = good;
        std::swap(cert.sigs[0], cert.sigs[1]);
        BOOST_CHECK_EQUAL(verify(cert), "bad-signature");
        // A member counted twice is not expressible, and repeating a signature does not help.
        cert = good;
        cert.sigs[1] = cert.sigs[0];
        BOOST_CHECK_EQUAL(verify(cert), "bad-signature");

        // Every signature carried must be valid, also beyond the threshold.
        cert = MakeCert(quorum, keys, {0, 1, 2, 3, 4}, HEIGHT, block);
        cert.sigs[4].back() ^= 1;
        BOOST_CHECK_EQUAL(verify(cert), "bad-signature");
        cert = good;
        cert.sigs[2].pop_back();
        BOOST_CHECK_EQUAL(verify(cert), "bad-signature");
        cert = good;
        cert.sigs[2].clear();
        BOOST_CHECK_EQUAL(verify(cert), "bad-signature");

        // A quorum without members certifies nothing.
        Quorum empty{quorum};
        empty.members.clear();
        cert = good;
        cert.signers.clear();
        cert.sigs.clear();
        BOOST_CHECK_EQUAL(CertErrorString(VerifyCertificate(cert, empty, CHAIN_ID)), "malformed");

        // Single attestations
        CAttestation attestation;
        attestation.nHeight = HEIGHT;
        attestation.blockHash = block;
        attestation.proTxHash = quorum.members[3].dmn->proTxHash;
        attestation.scheme = quorum.scheme;
        attestation.vchSig = Attest(keys[3], HEIGHT, block);
        int member{-1};
        BOOST_CHECK(VerifyAttestationMessage(attestation, quorum, CHAIN_ID, member) == CertError::OK);
        BOOST_CHECK_EQUAL(member, 3);
        CAttestation wrong{attestation};
        wrong.proTxHash = quorum.members[2].dmn->proTxHash;
        BOOST_CHECK(VerifyAttestationMessage(wrong, quorum, CHAIN_ID, member) == CertError::BAD_SIGNATURE);
        BOOST_CHECK_EQUAL(member, -1);
        wrong.proTxHash = TestHash(33);
        BOOST_CHECK(VerifyAttestationMessage(wrong, quorum, CHAIN_ID, member) == CertError::MALFORMED);
        wrong = attestation;
        wrong.scheme ^= 3;
        BOOST_CHECK(VerifyAttestationMessage(wrong, quorum, CHAIN_ID, member) == CertError::WRONG_SCHEME);
        wrong = attestation;
        wrong.nHeight = CYCLE + params.cycleLength;
        BOOST_CHECK(VerifyAttestationMessage(wrong, quorum, CHAIN_ID, member) == CertError::WRONG_CYCLE);
        wrong = attestation;
        wrong.vchSig.push_back(0);
        BOOST_CHECK(VerifyAttestationMessage(wrong, quorum, CHAIN_ID, member) == CertError::BAD_SIGNATURE);
    }
}

BOOST_AUTO_TEST_CASE(quorum_member_selection)
{
    std::vector<uint8_t> xmss_pub(XMSS_SCHEME_PUBKEY_SIZE, 0x22);
    xmss_pub[0] = xmss_pub[1] = xmss_pub[2] = 0;
    xmss_pub[3] = 1; // height 10: 1024 block heights
    const auto mldsa_key = [](uint8_t n) { return CAttestationKey{1, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, n)}; };

    constexpr int CYCLE{2400};
    CDeterministicMNList list;
    std::set<uint256> eligible_xmss, eligible_mldsa, eligible_evo_xmss;
    const auto add = [&](int i, MnType type, bool confirmed, bool banned, std::optional<int32_t> xmss_start, bool mldsa) {
        const uint256 protx{TestHash(2000 + i)};
        auto state{std::make_shared<CDeterministicMNState>()};
        state->netInfo = NetInfoInterface::MakeNetInfo(state->nVersion);
        state->keyIDOwner.begin()[0] = static_cast<uint8_t>(i + 1);
        if (confirmed) state->UpdateConfirmedHash(protx, TestHash(3000 + i));
        if (banned) state->BanIfNotBanned(100);
        if (xmss_start) {
            auto pub{xmss_pub};
            pub[10] = static_cast<uint8_t>(i);
            state->attKeys.Set(CAttestationKey{2, *xmss_start, pub}, 50);
        }
        if (mldsa) state->attKeys.Set(mldsa_key(static_cast<uint8_t>(i)), 50);
        auto mn{std::make_shared<CDeterministicMN>(i, type)};
        mn->proTxHash = protx;
        mn->collateralOutpoint = COutPoint{protx, 0};
        mn->pdmnState = state;
        list.AddMN(mn);
        return protx;
    };
    int index{0};
    for (int i = 0; i < 6; ++i)
        eligible_xmss.insert(add(index++, MnType::Regular, true, false, CYCLE - 500, false));
    for (int i = 0; i < 4; ++i) {
        const uint256 protx{add(index++, MnType::Evo, true, false, CYCLE, true)};
        eligible_xmss.insert(protx);
        eligible_evo_xmss.insert(protx);
        eligible_mldsa.insert(protx);
    }
    for (int i = 0; i < 3; ++i)
        eligible_mldsa.insert(add(index++, MnType::Regular, true, false, std::nullopt, true));
    add(index++, MnType::Regular, true, false, std::nullopt, false);      // no key
    add(index++, MnType::Regular, false, false, CYCLE, true);             // registration not confirmed
    add(index++, MnType::Regular, true, true, CYCLE, true);               // banned
    add(index++, MnType::Regular, true, false, CYCLE + 1, false);         // key starts after the cycle does
    add(index++, MnType::Regular, true, false, CYCLE - 1024 + 23, false); // key ends one block before the cycle does
    eligible_xmss.insert(add(index++, MnType::Regular, true, false, CYCLE - 1024 + 24, false)); // ends with the cycle

    const uint256 modifier{QuorumModifier(Consensus::LLMQType::LLMQ_PQ_TEST, TestHash(40))};
    const auto select = [&](int size, bool evo_only, uint8_t scheme, const uint256& mod) {
        const Consensus::PQQuorumParams params{Consensus::LLMQType::LLMQ_PQ_TEST, "test", size, size, 24, 4, evo_only};
        std::vector<uint256> members;
        for (const auto& member : SelectMembers(params, scheme, list, mod, CYCLE)) {
            BOOST_CHECK_EQUAL(member.key->SchemeByte(), scheme);
            BOOST_CHECK(member.dmn->pdmnState->attKeys.Get(scheme) == member.key.get());
            members.push_back(member.dmn->proTxHash);
        }
        return members;
    };
    const auto all_xmss{select(11, false, 2, modifier)};
    BOOST_CHECK_EQUAL(all_xmss.size(), 11U);
    BOOST_CHECK(std::set<uint256>(all_xmss.begin(), all_xmss.end()) == eligible_xmss);
    // One masternode short: no quorum, not a smaller one.
    BOOST_CHECK(select(12, false, 2, modifier).empty());

    const auto all_mldsa{select(7, false, 1, modifier)};
    BOOST_CHECK(std::set<uint256>(all_mldsa.begin(), all_mldsa.end()) == eligible_mldsa);
    BOOST_CHECK(select(8, false, 1, modifier).empty());
    const auto evo{select(4, true, 2, modifier)};
    BOOST_CHECK(std::set<uint256>(evo.begin(), evo.end()) == eligible_evo_xmss);
    BOOST_CHECK(select(5, true, 2, modifier).empty());
    BOOST_CHECK(select(1, false, 3, modifier).empty());

    // A smaller quorum is the head of the same ranking, and the ranking follows the modifier.
    const auto five{select(5, false, 2, modifier)};
    BOOST_REQUIRE_EQUAL(five.size(), 5U);
    BOOST_CHECK(std::equal(five.begin(), five.end(), all_xmss.begin()));
    BOOST_CHECK(select(5, false, 2, modifier) == five);
    const uint256 other_modifier{QuorumModifier(Consensus::LLMQType::LLMQ_PQ_TEST, TestHash(41))};
    BOOST_CHECK(select(11, false, 2, other_modifier) != all_xmss);
    BOOST_CHECK(QuorumModifier(Consensus::LLMQType::LLMQ_PQ_TEST_EVO, TestHash(40)) != modifier);
    BOOST_CHECK(QuorumModifier(Consensus::LLMQType::LLMQ_PQ_TEST, TestHash(40)) == modifier);

    const Consensus::PQQuorumParams cycle_params{Consensus::LLMQType::LLMQ_PQ_TEST, "test", 4, 3, 24, 4, false};
    BOOST_CHECK_EQUAL(CycleHeight(cycle_params, 2399), 2376);
    BOOST_CHECK_EQUAL(CycleHeight(cycle_params, 2400), 2400);
    BOOST_CHECK_EQUAL(CycleHeight(cycle_params, 2423), 2400);
    BOOST_CHECK_EQUAL(CycleHeight(cycle_params, 2424), 2424);
}

// A block that counts as validated and whose masternode list this node does not hold (a stale
// branch after -reindex-chainstate): the list manager would answer with an empty list, and a
// certificate would be judged by a quorum without members.
BOOST_FIXTURE_TEST_CASE(no_quorum_from_a_block_without_a_list, TestChainV19Setup)
{
    constexpr int WORK_HEIGHT{104};
    const Consensus::PQQuorumParams params{Consensus::LLMQType::LLMQ_PQ_TEST, "test", 4, 3, 8, 4, false};
    auto& dmnman{*Assert(m_node.chainman)->ActiveEvo().dmnman};
    const QuorumManager quorums{dmnman};
    const CBlockIndex* const work_block{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain()[WORK_HEIGHT])};
    BOOST_REQUIRE(work_block != nullptr);

    BOOST_CHECK(dmnman.HasListDataForBlock(work_block));
    const auto quorum{quorums.GetQuorum(params, 1, work_block, WORK_HEIGHT + WORK_DEPTH)};
    BOOST_REQUIRE(quorum != nullptr);
    BOOST_CHECK(quorum->workBlock == work_block && !quorum->IsValid());

    const uint256 unknown_hash{TestHash(104)};
    CBlockIndex unknown;
    unknown.phashBlock = &unknown_hash;
    unknown.nHeight = WORK_HEIGHT;
    unknown.pprev = const_cast<CBlockIndex*>(work_block->pprev);
    BOOST_CHECK(!dmnman.HasListDataForBlock(&unknown));
    BOOST_CHECK(quorums.GetQuorum(params, 1, &unknown, WORK_HEIGHT + WORK_DEPTH) == nullptr);
}

BOOST_AUTO_TEST_CASE(frozen_attesters_keep_their_seats)
{
    constexpr int CYCLE{2400};
    const auto key_of = [](uint8_t n, int32_t start = 0) {
        return start == 0 ? CAttestationKey{1, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, n)} : [&] {
            std::vector<uint8_t> pub(XMSS_SCHEME_PUBKEY_SIZE, n);
            pub[0] = pub[1] = pub[2] = 0;
            pub[3] = 1;
            return CAttestationKey{2, start, pub};
        }();
    };
    CDeterministicMNList list{TestHash(1), 2000, 0};
    std::vector<uint256> protx;
    for (int i = 0; i < 6; ++i) {
        protx.push_back(TestHash(2000 + i));
        auto state{std::make_shared<CDeterministicMNState>()};
        state->netInfo = NetInfoInterface::MakeNetInfo(state->nVersion);
        state->keyIDOwner.begin()[0] = static_cast<uint8_t>(i + 1);
        state->UpdateConfirmedHash(protx.back(), TestHash(3000 + i));
        auto mn{std::make_shared<CDeterministicMN>(i, MnType::Regular)};
        mn->proTxHash = protx.back();
        mn->collateralOutpoint = COutPoint{protx.back(), 0};
        mn->pdmnState = state;
        list.AddMN(mn);
    }
    const auto plain_bytes{Ser(list)};
    BOOST_CHECK(!list.HasAttestationData());
    const auto holder_of = [](const CDeterministicMNList& l, const CAttestationKey& key) {
        const auto holder{FindAttestationKeyHolder(l, key.GetId())};
        return holder ? holder->proTxHash : uint256{};
    };

    const auto update = [](CDeterministicMNList& l, const uint256& hash, const auto& change) {
        auto state{std::make_shared<CDeterministicMNState>(*l.GetListedMN(hash)->pdmnState)};
        change(*state);
        if (l.GetMN(hash)) {
            l.UpdateMN(hash, state);
        } else {
            l.UpdateDepartedAttester(hash, state);
        }
    };
    const auto members = [&](const CDeterministicMNList& l, int size) {
        const Consensus::PQQuorumParams params{Consensus::LLMQType::LLMQ_PQ_TEST, "test", size, size, 24, 4, false};
        std::set<uint256> out;
        for (const auto& member : SelectMembers(params, 1, l, TestHash(40), CYCLE))
            out.insert(member.dmn->proTxHash);
        return out;
    };
    // The step from one block's list to the next, as the list manager stores and replays it
    const auto next_block = [&](const CDeterministicMNList& from, const auto& change) {
        CDeterministicMNList to{from};
        to.SetHeight(from.GetHeight() + 1);
        to.SetBlockHash(TestHash(from.GetHeight() + 1));
        change(to);
        const auto built{from.BuildStoredDiff(to)};
        DataStream diff_stream{Ser(built)};
        CDeterministicMNListDiff diff;
        diff_stream >> diff;
        BOOST_CHECK(diff_stream.empty() && Ser(diff) == Ser(built));
        BOOST_CHECK_EQUAL(Ser(from.BuildDiff(to)) == Ser(built), !built.HasAttesterChanges());
        CBlockIndex index;
        const uint256 hash{to.GetBlockHash()};
        index.phashBlock = &hash;
        index.nHeight = to.GetHeight();
        CDeterministicMNList replayed{from};
        replayed.ApplyDiff(&index, diff);
        BOOST_CHECK(replayed.IsEqual(to));
        BOOST_CHECK(Ser(replayed) == Ser(to));
        DataStream stream{Ser(to)};
        CDeterministicMNList read;
        stream >> read;
        BOOST_CHECK(stream.empty() && read.IsEqual(to) && Ser(read) == Ser(to));
        return to;
    };

    // Five of the six register a key. A key sits in one slot, and the slot knows since when.
    list = next_block(list, [&](CDeterministicMNList& l) {
        for (int i = 0; i < 5; ++i)
            update(l, protx[i], [&](auto& state) { state.attKeys.Set(key_of(i + 1), l.GetHeight()); });
    });
    BOOST_CHECK(list.HasAttestationData());
    BOOST_CHECK(holder_of(list, key_of(1)) == protx[0]);
    BOOST_CHECK(holder_of(list, key_of(9)).IsNull());
    BOOST_CHECK_EQUAL(list.GetMN(protx[0])->pdmnState->attKeys.SinceHeight(1), 2001);
    BOOST_CHECK(Ser(list).size() > plain_bytes.size());
    BOOST_CHECK(members(list, 5).size() == 5 && members(list, 6).empty());

    // A slot whose key is replaced fifty times is stored at the size it had: the list holds the
    // keys there are and nothing about the keys there were.
    {
        const size_t stored{Ser(list).size()};
        CDeterministicMNList replaced{list};
        for (uint8_t n = 100; n < 150; ++n) {
            replaced = next_block(replaced, [&](CDeterministicMNList& l) {
                update(l, protx[0], [&](auto& state) { state.attKeys.Set(key_of(n), l.GetHeight()); });
            });
            BOOST_CHECK_EQUAL(Ser(replaced).size(), stored);
        }
        BOOST_CHECK(holder_of(replaced, key_of(1)).IsNull() && holder_of(replaced, key_of(148)).IsNull());
        BOOST_CHECK(holder_of(replaced, key_of(149)) == protx[0]);
    }

    // Before the freeze the keys go with the operator, a ban costs the seat, and a masternode
    // that leaves the list is gone. A key that lost its slot is free: nothing but the list of
    // the slots there are says which keys are taken, and no record of the past is kept.
    {
        const auto open{next_block(list, [&](CDeterministicMNList& l) {
            update(l, protx[0], [](auto& state) { state.BanIfNotBanned(2001); });
            update(l, protx[1], [](auto& state) { state.ResetOperatorAttestationKeys(); });
            l.RemoveMN(protx[2]);
        })};
        BOOST_CHECK(members(open, 2) == (std::set<uint256>{protx[3], protx[4]}));
        BOOST_CHECK(members(open, 3).empty());
        BOOST_CHECK_EQUAL(open.GetDepartedAttestersCount(), 0U);
        BOOST_CHECK(holder_of(open, key_of(2)).IsNull() && holder_of(open, key_of(3)).IsNull());
        BOOST_CHECK(holder_of(open, key_of(4)) == protx[3]);
        const auto again{next_block(open, [&](CDeterministicMNList& l) {
            update(l, protx[1], [&](auto& state) { state.attKeys.Set(key_of(2), l.GetHeight()); });
        })};
        BOOST_CHECK(holder_of(again, key_of(2)) == protx[1]);
        BOOST_CHECK_EQUAL(again.GetMN(protx[1])->pdmnState->attKeys.SinceHeight(1), 2003);
        BOOST_CHECK(members(again, 3) == (std::set<uint256>{protx[1], protx[3], protx[4]}));
    }

    // A key that was registered and lost within one block leaves nothing behind, whether the
    // operator changed or the masternode left: a stored diff needs no word about it.
    {
        const auto lost{next_block(list, [&](CDeterministicMNList& l) {
            update(l, protx[3], [&](auto& state) { state.attKeys.Set(key_of(23), l.GetHeight()); });
            update(l, protx[3], [](auto& state) { state.ResetOperatorAttestationKeys(); });
            update(l, protx[4], [&](auto& state) { state.attKeys.Set(key_of(24), l.GetHeight()); });
            l.RemoveMN(protx[4]);
        })};
        BOOST_CHECK(holder_of(lost, key_of(23)).IsNull() && holder_of(lost, key_of(24)).IsNull());
        BOOST_CHECK(lost.GetMN(protx[3])->pdmnState->attKeys.empty());
        BOOST_CHECK(!list.BuildStoredDiff(lost).HasAttesterChanges());
    }

    // A holder that leaves in the block of the freeze is frozen first
    {
        const auto left{next_block(list, [&](CDeterministicMNList& l) {
            for (int i = 0; i < 5; ++i)
                update(l, protx[i], [](auto& state) { state.attKeysFrozen = true; });
            l.RemoveMN(protx[2]);
        })};
        BOOST_CHECK(left.GetDepartedAttester(protx[2]) != nullptr);
        BOOST_CHECK(members(left, 5).size() == 5);
    }

    // The freeze: one state change per key holder.
    list = next_block(list, [&](CDeterministicMNList& l) {
        for (int i = 0; i < 5; ++i)
            update(l, protx[i], [](auto& state) { state.attKeysFrozen = true; });
    });
    const auto sml_before{list.to_sml()->CalcMerkleRoot()};

    // From then on none of that takes a seat: not a ban (an operator key revokes, quorum
    // commitments punish), not a new operator key (the owner key decides), not the collateral.
    list = next_block(list, [&](CDeterministicMNList& l) {
        update(l, protx[0], [](auto& state) { state.BanIfNotBanned(2003); });
        update(l, protx[1], [](auto& state) {
            state.ResetOperatorFields();
            state.ResetOperatorAttestationKeys();
            state.BanIfNotBanned(2003);
        });
        l.RemoveMN(protx[2]);
        // A rotation in the block the masternode leaves in is not lost on the way out
        update(l, protx[3], [&](auto& state) { state.attKeys.Set(key_of(13), l.GetHeight()); });
        l.RemoveMN(protx[3]);
    });
    BOOST_CHECK(members(list, 5) == (std::set<uint256>(protx.begin(), protx.begin() + 5)));
    BOOST_CHECK_EQUAL(list.GetAllMNsCount(), 4U);
    BOOST_CHECK_EQUAL(list.GetDepartedAttestersCount(), 2U);
    BOOST_CHECK(list.GetMN(protx[2]) == nullptr && list.GetDepartedAttester(protx[2]) != nullptr);
    BOOST_CHECK(list.GetDepartedAttester(protx[3])->pdmnState->attKeys.Get(1)->GetId() == key_of(13).GetId());
    // A key in the slot of a departed attester is taken like any other
    BOOST_CHECK(holder_of(list, key_of(13)) == protx[3]);
    BOOST_CHECK(holder_of(list, key_of(4)).IsNull());
    // A departed attester stays in the simplified list, as an entry that is not valid
    BOOST_CHECK_EQUAL(list.to_sml()->mnList.size(), 6U);
    BOOST_CHECK(list.to_sml()->CalcMerkleRoot() != sml_before);
    for (const auto& entry : list.to_sml()->mnList) {
        if (entry->proRegTxHash == protx[2]) BOOST_CHECK(!entry->isValid && entry->attKeys.size() == 1);
    }
    {
        const auto before{list};
        CDeterministicMNList after{list};
        after.SetBlockHash(TestHash(77));
        const auto diff{BuildSimplifiedDiff(before, after, false)};
        BOOST_CHECK(diff.mnList.empty() && diff.deletedMNs.empty());
    }

    // A holder that gives up its key and leaves in one block is not kept
    {
        const auto gone{next_block(list, [&](CDeterministicMNList& l) {
            update(l, protx[4], [](auto& state) { state.attKeys.Remove(1); });
            l.RemoveMN(protx[4]);
        })};
        BOOST_CHECK(gone.GetListedMN(protx[4]) == nullptr);
        BOOST_CHECK_EQUAL(gone.GetDepartedAttestersCount(), 2U);
        BOOST_CHECK(members(gone, 4).size() == 4 && members(gone, 5).empty());
    }

    // Only the attestation key changes a frozen slot: it replaces itself, also for a holder that
    // is no longer a masternode, and it can give the slot up.
    list = next_block(list, [&](CDeterministicMNList& l) {
        update(l, protx[2], [&](auto& state) { state.attKeys.Set(key_of(12), l.GetHeight()); });
        update(l, protx[4], [&](auto& state) { state.attKeys.Set(key_of(14), l.GetHeight()); });
    });
    BOOST_CHECK(list.GetDepartedAttester(protx[2])->pdmnState->attKeys.Get(1)->GetId() == key_of(12).GetId());
    BOOST_CHECK(members(list, 5).size() == 5);
    list = next_block(list, [&](CDeterministicMNList& l) {
        update(l, protx[3], [](auto& state) { state.attKeys.Remove(1); });
        update(l, protx[0], [](auto& state) { state.attKeys.Remove(1); });
    });
    BOOST_CHECK(list.GetDepartedAttester(protx[3]) == nullptr);
    BOOST_CHECK_EQUAL(list.GetDepartedAttestersCount(), 1U);
    BOOST_CHECK(list.GetMN(protx[0])->pdmnState->attKeysFrozen && list.GetMN(protx[0])->pdmnState->attKeys.empty());
    BOOST_CHECK(members(list, 3) == (std::set<uint256>{protx[1], protx[2], protx[4]}));
    BOOST_CHECK(members(list, 4).empty());
    // The keys that left their slots are held by nobody; the three that are left are
    for (const uint8_t gone : {1, 3, 4, 5, 13})
        BOOST_CHECK(holder_of(list, key_of(gone)).IsNull());
    BOOST_CHECK(holder_of(list, key_of(2)) == protx[1] && holder_of(list, key_of(12)) == protx[2] &&
                holder_of(list, key_of(14)) == protx[4]);
    // Without a departed attester the list is stored without the mark again
    {
        const auto no_departed{next_block(list, [&](CDeterministicMNList& l) {
            update(l, protx[2], [](auto& state) { state.attKeys.Remove(1); });
        })};
        BOOST_CHECK_EQUAL(no_departed.GetDepartedAttestersCount(), 0U);
        BOOST_CHECK_EQUAL(ReadLE32(Ser(no_departed).data() + 32), static_cast<uint32_t>(no_departed.GetHeight()));
        BOOST_CHECK(no_departed.HasAttestationData());
    }
    BOOST_CHECK_EQUAL(ReadLE32(Ser(list).data() + 32), static_cast<uint32_t>(list.GetHeight()) | 0x40000000U);

    // A list on which no key was ever registered is stored byte for byte as before.
    {
        DataStream stream{plain_bytes};
        CDeterministicMNList read;
        stream >> read;
        BOOST_CHECK(stream.empty() && Ser(read) == plain_bytes && !read.HasAttestationData());
        BOOST_CHECK_EQUAL(ReadLE32(plain_bytes.data() + 32), 2000U);
    }
}

BOOST_AUTO_TEST_CASE(masternode_state_carries_keys)
{
    CDeterministicMNState plain;
    plain.netInfo = NetInfoInterface::MakeNetInfo(plain.nVersion);
    plain.nRegisteredHeight = 5;
    const auto plain_bytes{Ser(plain)};

    CDeterministicMNState with_keys{plain};
    std::vector<uint8_t> xmss_pub(XMSS_SCHEME_PUBKEY_SIZE, 0x22);
    xmss_pub[0] = xmss_pub[1] = xmss_pub[2] = 0;
    xmss_pub[3] = 2;
    const CAttestationKey xmss_key{2, 900, xmss_pub};
    with_keys.attKeys.Set(xmss_key, 880);
    const auto key_bytes{Ser(with_keys)};
    // Without keys nothing about the stored state changes; with keys only the keys and the
    // freeze marker are added.
    BOOST_CHECK_EQUAL(key_bytes.size(), plain_bytes.size() + ::GetSerializeSize(with_keys.attKeys) + 1);
    {
        DataStream stream{plain_bytes};
        CDeterministicMNState read;
        stream >> read;
        BOOST_CHECK(stream.empty());
        BOOST_CHECK(read.attKeys.empty());
        BOOST_CHECK_EQUAL(read.nVersion, plain.nVersion);
        BOOST_CHECK(Ser(read) == plain_bytes);
    }
    {
        DataStream stream{key_bytes};
        CDeterministicMNState read;
        stream >> read;
        BOOST_CHECK(stream.empty());
        BOOST_CHECK(read.attKeys == with_keys.attKeys);
        BOOST_CHECK(!read.attKeysFrozen);
        BOOST_CHECK_EQUAL(read.nVersion, plain.nVersion);
        BOOST_CHECK(Ser(read) == key_bytes);
    }
    {
        // The marker of the freeze is state of its own: it survives the keys.
        CDeterministicMNState frozen{with_keys};
        frozen.attKeysFrozen = true;
        BOOST_CHECK_EQUAL(CDeterministicMNStateDiff(with_keys, frozen).fields,
                          static_cast<uint32_t>(CDeterministicMNStateDiff::Field_attKeysFrozen));
        frozen.ResetOperatorAttestationKeys();
        BOOST_CHECK(frozen.attKeys == with_keys.attKeys);
        frozen.attKeys.Remove(2);
        DataStream stream{Ser(frozen)};
        CDeterministicMNState read;
        stream >> read;
        BOOST_CHECK(stream.empty() && read.attKeys.empty() && read.attKeysFrozen);

        CDeterministicMNState open{with_keys};
        open.ResetOperatorAttestationKeys();
        BOOST_CHECK(open.attKeys.empty());
    }

    // The state diff has a field for the keys and applies it both ways.
    const CDeterministicMNStateDiff added{plain, with_keys};
    BOOST_CHECK_EQUAL(added.fields, static_cast<uint32_t>(CDeterministicMNStateDiff::Field_attKeys));
    CDeterministicMNState applied{plain};
    {
        DataStream stream{};
        stream << added;
        CDeterministicMNStateDiff read;
        stream >> read;
        read.ApplyToState(applied);
    }
    BOOST_CHECK(applied.attKeys == with_keys.attKeys);
    const CDeterministicMNStateDiff removed{with_keys, plain};
    BOOST_CHECK_EQUAL(removed.fields, static_cast<uint32_t>(CDeterministicMNStateDiff::Field_attKeys));
    removed.ApplyToState(applied);
    BOOST_CHECK(applied.attKeys.empty());
    BOOST_CHECK_EQUAL(CDeterministicMNStateDiff(plain, plain).fields, 0U);

    // The simplified list entry names each key by scheme, start height and id, in its hash and
    // on the wire: 37 bytes a key whatever the scheme.
    CSimplifiedMNListEntry entry;
    entry.nVersion = ProTxVersion::BasicBLS;
    entry.netInfo = NetInfoInterface::MakeNetInfo(entry.nVersion);
    entry.proRegTxHash = TestHash(50);
    entry.isValid = true;
    const uint256 without{entry.CalcHash()};
    const auto network{ProtocolSerParams::Network(PROTOCOL_VERSION)};
    const auto entry_plain_bytes{Ser(network(entry))};
    pqattest::CAttestationKeySet entry_keys;
    entry_keys.Set(xmss_key, 880);
    entry_keys.Set(CAttestationKey{1, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, 0x11)}, 870);
    entry.attKeys = entry_keys.Refs();
    BOOST_CHECK_EQUAL(entry.attKeys.size(), 2U);
    BOOST_CHECK(entry.attKeys[1].keyId == xmss_key.GetId() && entry.attKeys[1].startHeight == 900);
    const uint256 with{entry.CalcHash()};
    BOOST_CHECK(with != without);
    {
        const auto bytes{Ser(network(entry))};
        BOOST_CHECK_EQUAL(bytes.size(), entry_plain_bytes.size() + 1 + 2 * 37);
        DataStream stream{bytes};
        CSimplifiedMNListEntry read;
        stream >> network(read);
        BOOST_CHECK(stream.empty());
        BOOST_CHECK(read == entry);
        BOOST_CHECK_EQUAL(read.nVersion, entry.nVersion);
        BOOST_CHECK(read.CalcHash() == with);
    }
    // Since when a key holds its slot is state of the full list, not of the simplified one
    entry_keys.Set(xmss_key, 881);
    entry.attKeys = entry_keys.Refs();
    BOOST_CHECK(entry.CalcHash() == with);
    entry_keys.Set(CAttestationKey{2, 901, xmss_pub}, 880);
    entry.attKeys = entry_keys.Refs();
    BOOST_CHECK(entry.CalcHash() != with);
    xmss_pub[20] ^= 1;
    entry_keys.Set(CAttestationKey{2, 900, xmss_pub}, 880);
    entry.attKeys = entry_keys.Refs();
    BOOST_CHECK(entry.CalcHash() != with);
    entry.attKeys.clear();
    BOOST_CHECK(entry.CalcHash() == without);
    BOOST_CHECK(Ser(network(entry)) == entry_plain_bytes);
}

BOOST_AUTO_TEST_CASE(update_attestation_payload)
{
    CProUpAttTx payload;
    payload.proTxHash = TestHash(60);
    payload.key = CAttestationKey{1, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, 0x11)};
    payload.inputsHash = TestHash(61);
    payload.vchPopSig.assign(mldsa65::SIG_SIZE, 0x33);
    payload.authType = CProUpAttTx::AUTH_OPERATOR;
    payload.vchAuthSig.assign(96, 0x44);

    const auto valid = [](const CProUpAttTx& tx) {
        TxValidationState state;
        return tx.IsTriviallyValid(state) ? std::string{"ok"} : state.GetRejectReason();
    };
    BOOST_CHECK_EQUAL(valid(payload), "ok");

    const auto bytes{Ser(payload)};
    {
        DataStream stream{bytes};
        CProUpAttTx read;
        stream >> read;
        BOOST_CHECK(stream.empty());
        BOOST_CHECK(Ser(read) == bytes);
        BOOST_CHECK(read.key == payload.key);
    }
    for (size_t cut = 2; cut < bytes.size(); cut += 211) {
        BOOST_CHECK(!Deserializes<CProUpAttTx>(Span{bytes}.first(cut)));
    }

    // The authorisation signs everything but itself.
    const uint256 sig_hash{::SerializeSigHash(payload)};
    CProUpAttTx changed{payload};
    changed.vchAuthSig.assign(96, 0x55);
    BOOST_CHECK(::SerializeSigHash(changed) == sig_hash);
    changed = payload;
    changed.vchPopSig[0] ^= 1;
    BOOST_CHECK(::SerializeSigHash(changed) != sig_hash);
    changed = payload;
    changed.authType = CProUpAttTx::AUTH_ATTESTATION_KEY;
    BOOST_CHECK(::SerializeSigHash(changed) != sig_hash);
    changed = payload;
    changed.key = CAttestationKey{1, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, 0x12)};
    BOOST_CHECK(::SerializeSigHash(changed) != sig_hash);

    changed = payload;
    changed.nVersion = 0;
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-version");
    changed.nVersion = 2;
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-version");
    changed = payload;
    changed.key = CAttestationKey{1, 0, std::vector<uint8_t>(100, 0x11)};
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-key");
    changed.key = CAttestationKey{1, 7, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, 0x11)};
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-key");
    changed.key = CAttestationKey{9, 0, std::vector<uint8_t>(mldsa65::PUBKEY_SIZE, 0x11)};
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-key");
    changed = payload;
    changed.vchPopSig.pop_back();
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-pop-size");
    changed = payload;
    changed.authType = 3;
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-auth-type");
    changed = payload;
    changed.nAuthExpiry = 1;
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-auth-expiry");
    BOOST_CHECK(::SerializeSigHash(changed) != sig_hash);
    changed = payload;
    changed.vchAuthSig.push_back(0);
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-auth-size");
    changed = payload;
    changed.authType = CProUpAttTx::AUTH_ATTESTATION_KEY;
    changed.vchAuthSig.clear();
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-auth-size");
    // A key is replaced by a key of its scheme: the authorisation has that scheme's size
    changed.vchAuthSig.assign(slhdsa::SIG_SIZE, 0);
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-auth-size");
    changed.vchAuthSig.assign(mldsa65::SIG_SIZE, 0);
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-auth-expiry");
    changed.nAuthExpiry = 700;
    BOOST_CHECK_EQUAL(valid(changed), "ok");
    // A key that leaves its slot proves nothing and is good until a height like a rotation
    changed.authType = CProUpAttTx::AUTH_EXIT;
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-pop-size");
    changed.vchPopSig.clear();
    BOOST_CHECK_EQUAL(valid(changed), "ok");
    changed.nAuthExpiry = 0;
    BOOST_CHECK_EQUAL(valid(changed), "bad-proupatt-auth-expiry");
    {
        Authorization authorization{CProUpAttTx::AUTH_EXIT, 700, std::vector<uint8_t>(64, 1)};
        const auto auth_bytes{Ser(authorization)};
        BOOST_CHECK(Deserializes<Authorization>(auth_bytes));
        BOOST_CHECK(!Deserializes<Authorization>(Span{auth_bytes}.first(auth_bytes.size() - 1)));
    }

    Registration registration{payload.proTxHash, payload.key, payload.vchPopSig};
    const auto reg_bytes{Ser(registration)};
    BOOST_CHECK(Deserializes<Registration>(reg_bytes));
    BOOST_CHECK(!Deserializes<Registration>(Span{reg_bytes}.first(reg_bytes.size() - 1)));

    // An XMSS key's management signatures are SLH-DSA signatures: of the new key for its proof
    // of possession, of the old key for its replacement. The largest payload is such a rotation.
    CProUpAttTx rotation{payload};
    rotation.key = CAttestationKey{2, 800, XmssShapedKey(20)};
    BOOST_CHECK_EQUAL(valid(rotation), "bad-proupatt-pop-size");
    rotation.vchPopSig.assign(slhdsa::SIG_SIZE, 0x33);
    BOOST_CHECK_EQUAL(valid(rotation), "ok");
    rotation.authType = CProUpAttTx::AUTH_ATTESTATION_KEY;
    rotation.nAuthExpiry = 900;
    BOOST_CHECK_EQUAL(valid(rotation), "bad-proupatt-auth-size");
    rotation.vchAuthSig.assign(xmss::SigSize(20), 0x44);
    BOOST_CHECK_EQUAL(valid(rotation), "bad-proupatt-auth-size");
    rotation.vchAuthSig.assign(slhdsa::SIG_SIZE, 0x44);
    BOOST_CHECK_EQUAL(valid(rotation), "ok");
    const auto rotation_bytes{Ser(rotation)};
    BOOST_CHECK(Deserializes<CProUpAttTx>(rotation_bytes));
    BOOST_CHECK_GT(rotation_bytes.size(), size_t{MAX_TX_EXTRA_PAYLOAD});
    BOOST_CHECK_LE(rotation_bytes.size(), size_t{MAX_TX_EXTRA_PAYLOAD_ATTESTATION});
    // The largest ML-DSA payload still fits the limit every other special transaction has
    CProUpAttTx mldsa_rotation{payload};
    mldsa_rotation.authType = CProUpAttTx::AUTH_ATTESTATION_KEY;
    mldsa_rotation.nAuthExpiry = 900;
    mldsa_rotation.vchAuthSig.assign(mldsa65::SIG_SIZE, 0x44);
    BOOST_CHECK_EQUAL(valid(mldsa_rotation), "ok");
    BOOST_CHECK_LE(Ser(mldsa_rotation).size(), size_t{MAX_TX_EXTRA_PAYLOAD});
    // The payload limit is the type's own
    CMutableTransaction mtx;
    mtx.nVersion = 3;
    mtx.vin.emplace_back(COutPoint{TestHash(62), 0});
    mtx.vout.emplace_back(1, CScript{} << OP_TRUE);
    mtx.vExtraPayload.assign(rotation_bytes.begin(), rotation_bytes.end());
    const auto check = [&](uint16_t type, size_t payload_size) {
        mtx.nType = type;
        mtx.vExtraPayload.resize(payload_size);
        TxValidationState state;
        return CheckTransaction(CTransaction{mtx}, state) ? std::string{"ok"} : state.GetRejectReason();
    };
    BOOST_CHECK_EQUAL(check(TRANSACTION_PROVIDER_UPDATE_ATTESTATION, rotation_bytes.size()), "ok");
    BOOST_CHECK_EQUAL(check(TRANSACTION_PROVIDER_UPDATE_ATTESTATION, MAX_TX_EXTRA_PAYLOAD_ATTESTATION), "ok");
    BOOST_CHECK_EQUAL(check(TRANSACTION_PROVIDER_UPDATE_ATTESTATION, MAX_TX_EXTRA_PAYLOAD_ATTESTATION + 1),
                      "bad-txns-payload-oversize");
    BOOST_CHECK_EQUAL(check(TRANSACTION_PROVIDER_UPDATE_SERVICE, MAX_TX_EXTRA_PAYLOAD), "ok");
    BOOST_CHECK_EQUAL(check(TRANSACTION_PROVIDER_UPDATE_SERVICE, MAX_TX_EXTRA_PAYLOAD + 1), "bad-txns-payload-oversize");
}

BOOST_AUTO_TEST_CASE(retired_coinbase_field_is_checked_as_written)
{
    CCbTx cbtx;
    cbtx.nVersion = CCbTx::Version::CLSIG_AND_BALANCE;
    cbtx.nHeight = 1234;
    cbtx.merkleRootMNList = TestHash(70);
    cbtx.merkleRootQuorums = TestHash(71);
    cbtx.creditPoolBalance = 5 * COIN;
    const auto payload{Ser(cbtx)};
    // version (2), height (4), two roots (64), then the height offset and the signature
    constexpr size_t FIELD{2 + 4 + 32 + 32};
    BOOST_REQUIRE_EQUAL(payload.size(), FIELD + 1 + CBLSSignature::SerSize + 8);
    BOOST_CHECK(chainlock::CoinbaseChainLockFieldIsNull(payload));

    for (const size_t offset : {FIELD, FIELD + 1, FIELD + 50, FIELD + CBLSSignature::SerSize}) {
        auto changed{payload};
        changed[offset] = 1;
        BOOST_CHECK(!chainlock::CoinbaseChainLockFieldIsNull(changed));
    }
    // Bytes that are no signature at all decode to "no signature": the bytes decide, not the decoding.
    auto garbage{payload};
    std::fill(garbage.begin() + FIELD + 1, garbage.begin() + FIELD + 1 + CBLSSignature::SerSize, uint8_t{0xff});
    BOOST_CHECK(!chainlock::CoinbaseChainLockFieldIsNull(garbage));
    DataStream stream{garbage};
    CCbTx decoded;
    stream >> decoded;
    BOOST_CHECK(!decoded.bestCLSignature.Get().IsValid());
    // What follows the field does not matter, a payload too short to hold it is not null.
    auto balance{payload};
    balance.back() ^= 1;
    BOOST_CHECK(chainlock::CoinbaseChainLockFieldIsNull(balance));
    BOOST_CHECK(!chainlock::CoinbaseChainLockFieldIsNull(Span{payload}.first(FIELD + CBLSSignature::SerSize)));
    BOOST_CHECK(!chainlock::CoinbaseChainLockFieldIsNull({}));
}

namespace {
struct PqclActiveSetup : public TestChainSetup {
    PqclActiveSetup() :
        TestChainSetup(100, ChainType::REGTEST, {"-pqclactivationheight=1", "-pqclparams=mldsa65:4:3:8"})
    {
    }
};
} // namespace

BOOST_FIXTURE_TEST_CASE(waiting_certificates_of_chosen_peers_stay, PqclActiveSetup)
{
    // A certificate for a block this node does not have waits for it, and the room for waiting
    // certificates is bounded. Peers that connected to this node push out what other such peers
    // made it wait for, not what the peers it chose itself did.
    Manager::Options options;
    options.memory_only = true;
    Manager manager{*Assert(m_node.chainman), *m_node.chainman->ActiveEvo().dmnman, *Assert(m_node.chainlocks), options};
    const CBlockIndex* const tip{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    (void)manager.UpdatedBlockTip(tip);
    const auto offer = [&](NodeId from, uint32_t n, bool outbound) {
        CChainLockCert cert;
        cert.scheme = 1;
        cert.nHeight = tip->nHeight + 1;
        cert.blockHash = TestHash(9000 + n);
        cert.signers = {true, true, true, false};
        cert.sigs.assign(3, std::vector<uint8_t>(mldsa65::SIG_SIZE, static_cast<uint8_t>(n)));
        (void)manager.ProcessCertificate(from, cert, nullptr, outbound);
        return manager.HasPending(cert.blockHash);
    };
    const auto waiting = [&](uint32_t n) { return manager.HasPending(TestHash(9000 + n)); };
    const auto count = [&] { return manager.GetInfo()["pending"].getInt<int>(); };

    BOOST_CHECK(offer(/*from=*/1, 0, /*outbound=*/true));
    for (uint32_t i = 1; i <= 20; ++i)
        BOOST_CHECK(offer(100 + i, i, /*outbound=*/false));
    BOOST_CHECK_EQUAL(count(), 16);
    BOOST_CHECK(waiting(0));
    BOOST_CHECK(!waiting(1) && !waiting(5) && waiting(6) && waiting(20));
    // A peer has room for two; its third displaces its own first
    BOOST_CHECK(offer(120, 21, false) && offer(120, 22, false));
    BOOST_CHECK(!waiting(20) && waiting(21) && waiting(22) && waiting(0));

    // The peers this node chose displace the others, and then each other
    for (uint32_t i = 2; i <= 16; ++i)
        BOOST_CHECK(offer(i, 30 + i, /*outbound=*/true));
    BOOST_CHECK_EQUAL(count(), 16);
    BOOST_CHECK(waiting(0) && !waiting(21) && !waiting(22));
    BOOST_CHECK(!offer(200, 60, /*outbound=*/false));
    BOOST_CHECK_EQUAL(count(), 16);
    BOOST_CHECK(waiting(0));
    BOOST_CHECK(offer(17, 61, /*outbound=*/true));
    BOOST_CHECK(!waiting(0) && waiting(32));
    BOOST_CHECK_EQUAL(count(), 16);
}

BOOST_AUTO_TEST_CASE(stage_heights_are_the_chain_parameters)
{
    // Enforcement and freeze are heights of the chain parameters, whenever the deployment became
    // active. A stage whose height the activation did not precede is not reached at all.
    const auto stages_with = [](const std::string& params, int activation) {
        ArgsManager args;
        args.ForceSetArg("-pqclparams", params);
        args.ForceSetArg("-pqclactivationheight", ToString(activation));
        const auto chain{CreateChainParams(args, ChainType::REGTEST)};
        VersionBitsCache cache;
        return GetStages(nullptr, chain->GetConsensus(), cache);
    };
    {
        const Stages stages{stages_with("xmss:4:3:8:400:480", 300)};
        BOOST_CHECK_EQUAL(stages.activation, 300);
        BOOST_CHECK_EQUAL(stages.enforcement, 400);
        BOOST_CHECK_EQUAL(stages.freeze, 480);
        BOOST_CHECK(stages.Active(300) && !stages.Active(299));
        BOOST_CHECK(stages.Enforced(400) && !stages.Enforced(399));
        BOOST_CHECK(stages.Frozen(480) && !stages.Frozen(479));
    }
    {
        // The same heights with another activation: they do not move with it
        const Stages stages{stages_with("xmss:4:3:8:400:480", 350)};
        BOOST_CHECK_EQUAL(stages.enforcement, 400);
        BOOST_CHECK_EQUAL(stages.freeze, 480);
    }
    {
        // Certificates may be enforced from the activation on; a freeze needs a block before it
        // in which a key can be registered
        const Stages stages{stages_with("xmss:4:3:8:400:400", 400)};
        BOOST_CHECK_EQUAL(stages.enforcement, 400);
        BOOST_CHECK_EQUAL(stages.freeze, Stages::NEVER);
        BOOST_CHECK(!stages.Frozen(1000000));
    }
    {
        // Active too late for both: neither stage is reached, whatever the height
        const Stages stages{stages_with("xmss:4:3:8:400:480", 500)};
        BOOST_CHECK_EQUAL(stages.activation, 500);
        BOOST_CHECK_EQUAL(stages.enforcement, Stages::NEVER);
        BOOST_CHECK_EQUAL(stages.freeze, Stages::NEVER);
        BOOST_CHECK(!stages.Enforced(1000000) && !stages.Frozen(1000000));
    }
    {
        const Stages stages{stages_with("xmss:4:3:8:-1:480", 300)};
        BOOST_CHECK_EQUAL(stages.enforcement, Stages::NEVER);
        BOOST_CHECK_EQUAL(stages.freeze, 480);
    }
}

BOOST_FIXTURE_TEST_CASE(attestation_data_format_is_marked, TestChainV19Setup)
{
    // A database whose tip was connected with the deployment active carries the mark of the
    // build that wrote it. One that does not was written by a build from before there was a
    // mark, and its lists and diffs would parse as something they are not.
    auto& dmnman{*Assert(m_node.chainman)->ActiveEvo().dmnman};
    BOOST_CHECK(dmnman.CanReadAttestationData(/*active_at_tip=*/false));
    BOOST_CHECK(!dmnman.CanReadAttestationData(/*active_at_tip=*/true));
    // The mark is written with the block that needs it. A block that fails to connect takes it
    // back out with the rest of its database transaction, and the next block puts it there again.
    CEvoDB& evodb{*Assert(m_node.chainman)->ActiveEvo().evodb};
    {
        LOCK(::cs_main);
        auto failed_block{evodb.BeginTransaction()};
        dmnman.MarkAttestationFormat();
        BOOST_CHECK(dmnman.CanReadAttestationData(/*active_at_tip=*/true));
        failed_block->Rollback();
    }
    BOOST_CHECK(!dmnman.CanReadAttestationData(/*active_at_tip=*/true));
    {
        LOCK(::cs_main);
        auto next_block{evodb.BeginTransaction()};
        dmnman.MarkAttestationFormat();
        next_block->Commit();
    }
    BOOST_CHECK(dmnman.CanReadAttestationData(/*active_at_tip=*/true));
    BOOST_CHECK(dmnman.CanReadAttestationData(/*active_at_tip=*/false));
    dmnman.MarkAttestationFormat();
    BOOST_CHECK(dmnman.CanReadAttestationData(/*active_at_tip=*/true));
}

BOOST_AUTO_TEST_CASE(chain_parameters)
{
    const auto main{CreateChainParams(ArgsManager{}, ChainType::MAIN)};
    const auto testnet{CreateChainParams(ArgsManager{}, ChainType::TESTNET)};
    for (const auto* params : {main.get(), testnet.get()}) {
        const auto& consensus{params->GetConsensus()};
        const auto& deployment{consensus.vDeployments[Consensus::DEPLOYMENT_PQCL]};
        BOOST_CHECK_EQUAL(deployment.bit, 17);
        BOOST_CHECK_EQUAL(deployment.nStartTime, Consensus::BIP9Deployment::NEVER_ACTIVE);
        BOOST_CHECK_EQUAL(consensus.pqcl.activationHeight, Consensus::PQCLParams::NEVER);
        BOOST_CHECK_EQUAL(consensus.pqcl.enforceHeight, Consensus::PQCLParams::NEVER);
        BOOST_CHECK_EQUAL(consensus.pqcl.freezeHeight, Consensus::PQCLParams::NEVER);
        BOOST_CHECK_EQUAL(consensus.pqcl.freezeContestWindow, 0);
        BOOST_CHECK_GE(consensus.pqcl.minXmssHeight, 16);
        for (const auto* quorum : {&consensus.pqcl.chainlocks, &consensus.pqcl.platform}) {
            BOOST_CHECK_GE(static_cast<int>(quorum->type), 130);
            BOOST_CHECK_LE(static_cast<int>(quorum->type), 139);
            BOOST_CHECK_LE(quorum->size, Consensus::MAX_PQ_QUORUM_SIZE);
            // More than two thirds: conflicting certificates need over a third of the quorum in both.
            BOOST_CHECK_GT(3 * quorum->threshold, 2 * quorum->size);
            BOOST_CHECK(consensus.pqcl.GetQuorum(quorum->type) == quorum);
            // No type shared with a BLS quorum.
            BOOST_CHECK(std::ranges::none_of(consensus.llmqs, [&](const auto& llmq) { return llmq.type == quorum->type; }));
        }
        BOOST_CHECK(consensus.pqcl.GetQuorum(Consensus::LLMQType::LLMQ_NONE) == nullptr);
        BOOST_CHECK(consensus.pqcl.GetQuorum(Consensus::LLMQType::LLMQ_50_60) == nullptr);
        BOOST_CHECK(consensus.pqcl.IsRegistrationScheme(1));
        BOOST_CHECK(consensus.pqcl.IsRegistrationScheme(2));
        BOOST_CHECK(!consensus.pqcl.IsRegistrationScheme(0));
        BOOST_CHECK(!consensus.pqcl.IsRegistrationScheme(3));
        BOOST_CHECK(!consensus.pqcl.IsRegistrationScheme(9));
    }

    const auto regtest_with = [](const std::vector<std::string>& values) {
        ArgsManager args;
        for (const auto& value : values)
            args.ForceSetArg(value.substr(0, value.find('=')), value.substr(value.find('=') + 1));
        return CreateChainParams(args, ChainType::REGTEST);
    };
    {
        const auto params{regtest_with({"-pqclparams=mldsa65:6:5:16:400:480:20", "-pqclplatformparams=5:4:12"})};
        const auto& pqcl{params->GetConsensus().pqcl};
        BOOST_CHECK_EQUAL(pqcl.scheme, 1);
        BOOST_CHECK_EQUAL(pqcl.chainlocks.size, 6);
        BOOST_CHECK_EQUAL(pqcl.chainlocks.threshold, 5);
        BOOST_CHECK_EQUAL(pqcl.chainlocks.cycleLength, 16);
        BOOST_CHECK_EQUAL(pqcl.enforceHeight, 400);
        BOOST_CHECK_EQUAL(pqcl.freezeHeight, 480);
        BOOST_CHECK_EQUAL(pqcl.freezeContestWindow, 20);
        BOOST_CHECK_EQUAL(pqcl.platform.size, 5);
        BOOST_CHECK_EQUAL(pqcl.platform.threshold, 4);
        BOOST_CHECK_EQUAL(pqcl.platform.cycleLength, 12);
    }
    {
        const auto params{regtest_with({"-pqclparams=xmss:4:3:9"})};
        const auto& pqcl{params->GetConsensus().pqcl};
        BOOST_CHECK_EQUAL(pqcl.scheme, 2);
        BOOST_CHECK_EQUAL(pqcl.enforceHeight, Consensus::PQCLParams::NEVER);
        BOOST_CHECK_EQUAL(pqcl.freezeHeight, Consensus::PQCLParams::NEVER);
        BOOST_CHECK_EQUAL(pqcl.freezeContestWindow, 0);
        BOOST_CHECK_EQUAL(pqcl.activationHeight, Consensus::PQCLParams::NEVER);
    }
    BOOST_CHECK_EQUAL(regtest_with({"-pqclactivationheight=120"})->GetConsensus().pqcl.activationHeight, 120);
    for (const std::string bad : {"-pqclparams=ecdsa:4:3:9", "-pqclparams=xmss:4:5:9", "-pqclparams=xmss:4:0:9",
                                  "-pqclparams=xmss:0:0:9", "-pqclparams=xmss:401:300:9", "-pqclparams=xmss:4:3:0",
                                  "-pqclparams=xmss:4:3", "-pqclparams=xmss:4:3:9:-2", "-pqclparams=xmss:4:3:9:1:2:3:4",
                                  "-pqclparams=xmss:4:3:9:1:2:-1", "-pqclparams=xmss:4:3:9:1:2:3",
                                  "-pqclparams=xmss:4:3:9:1:-1:3",
                                  "-pqclparams=xmss:a:3:9", "-pqclplatformparams=4:5:9", "-pqclplatformparams=4:3",
                                  "-pqclactivationheight=0", "-pqclactivationheight=-1", "-pqclactivationheight=x"}) {
        BOOST_CHECK_THROW(regtest_with({bad}), std::runtime_error);
    }

    // On a devnet -vbparams was never read. It is read for pqcl now, and for nothing else: what a
    // devnet's configuration says there about other deployments, well formed or not, is still
    // not looked at.
    const auto devnet_with = [](const std::vector<std::string>& vbparams) {
        ArgsManager args;
        args.AddArg("-devnet", "", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
        args.AddArg("-vbparams", "", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
        std::vector<std::string> strings{"dashd", "-devnet=pqcltest"};
        for (const auto& value : vbparams)
            strings.push_back("-vbparams=" + value);
        std::vector<const char*> argv;
        for (const auto& string : strings)
            argv.push_back(string.c_str());
        std::string error;
        BOOST_REQUIRE_MESSAGE(args.ParseParameters(argv.size(), argv.data(), error), error);
        return CreateChainParams(args, ChainType::DEVNET);
    };
    {
        const auto params{devnet_with({"testdummy:not-a-number:7", "nonsense", "v24:0:999999999999:0:10:8:6:5:0",
                                       "pqcl:1:999999999999:50:10:8:6:5:0"})};
        const auto& deployments{params->GetConsensus().vDeployments};
        BOOST_CHECK_EQUAL(deployments[Consensus::DEPLOYMENT_PQCL].nStartTime, 1);
        BOOST_CHECK_EQUAL(deployments[Consensus::DEPLOYMENT_PQCL].min_activation_height, 50);
        const auto plain{devnet_with({})};
        BOOST_CHECK_EQUAL(deployments[Consensus::DEPLOYMENT_V24].nStartTime,
                          plain->GetConsensus().vDeployments[Consensus::DEPLOYMENT_V24].nStartTime);
        BOOST_CHECK_EQUAL(plain->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQCL].nStartTime,
                          Consensus::BIP9Deployment::NEVER_ACTIVE);
    }
    BOOST_CHECK_THROW(devnet_with({"pqcl:not-a-number:7"}), std::runtime_error);
}

BOOST_AUTO_TEST_SUITE_END()

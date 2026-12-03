// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>

#include <evo/deterministicmns.h>
#include <evo/dmnstate.h>
#include <evo/netinfo.h>
#include <hash.h>
#include <pqattest/attkey.h>
#include <pqattest/certificate.h>
#include <pqattest/pqsig.h>
#include <pqattest/quorum.h>
#include <support/allocators/secure.h>

#include <array>
#include <cassert>
#include <memory>
#include <string>
#include <vector>

using namespace pqattest;

namespace {
const uint256 CHAIN_ID{uint256S("be7c")};
const uint256 BLOCK{uint256S("b10c")};
constexpr int HEIGHT{1000};
constexpr int CYCLE{984};

Span<const uint8_t> HashBytes(const uint256& hash) { return {hash.begin(), hash.size()}; }
Span<const uint8_t> Context() { return {reinterpret_cast<const uint8_t*>(MLDSA_CONTEXT.data()), MLDSA_CONTEXT.size()}; }

struct MldsaKey {
    std::vector<uint8_t> pubkey;
    SecureVector seckey;
};

MldsaKey MakeMldsaKey(uint32_t n)
{
    std::array<uint8_t, mldsa65::SEED_SIZE> seed{};
    WriteLE32(seed.data(), n);
    MldsaKey key;
    const bool ok{mldsa65::KeyGen(seed, key.pubkey, key.seckey)};
    assert(ok);
    return key;
}

std::vector<uint8_t> MldsaSign(const MldsaKey& key, const uint256& msg)
{
    const std::array<uint8_t, mldsa65::RND_SIZE> rnd{};
    std::vector<uint8_t> sig;
    const bool ok{mldsa65::Sign(key.seckey, HashBytes(msg), Context(), rnd, sig)};
    assert(ok);
    return sig;
}

struct XmssKey {
    int height;
    std::vector<uint8_t> seed;
    std::vector<uint8_t> nodes;
    std::vector<uint8_t> pubkey;

    explicit XmssKey(int height_in, int threads) :
        height{height_in},
        seed(xmss::SEED_SIZE, 0x5a)
    {
        const bool ok{xmss::BuildTree(height, seed, threads, nodes)};
        assert(ok);
        const uint8_t* const root{nodes.data() + xmss::NodeOffset(height, height, 0) * xmss::HASH_SIZE};
        pubkey = xmss::MakePubKey(height, seed, Span{root, xmss::HASH_SIZE});
    }

    std::vector<uint8_t> Sign(uint32_t leaf, const uint256& msg) const
    {
        const xmss::NodeReader reader{[this](int level, uint32_t index, Span<uint8_t> out) {
            const uint8_t* const node{nodes.data() + xmss::NodeOffset(height, level, index) * xmss::HASH_SIZE};
            std::copy(node, node + xmss::HASH_SIZE, out.begin());
            return true;
        }};
        std::vector<uint8_t> sig;
        const bool ok{xmss::Sign(height, seed, reader, leaf, HashBytes(msg), sig)};
        assert(ok);
        return sig;
    }
};

Quorum MakeQuorum(Scheme scheme, int size, int threshold, const std::vector<CAttestationKey>& keys)
{
    Quorum quorum;
    quorum.params =
        Consensus::PQQuorumParams{Consensus::LLMQType::LLMQ_PQ_TEST, "bench", size, threshold, 24, 1, false};
    quorum.scheme = static_cast<uint8_t>(scheme);
    quorum.cycleHeight = CYCLE;
    for (int i = 0; i < size; ++i) {
        auto dmn{std::make_shared<CDeterministicMN>(i)};
        dmn->proTxHash = (HashWriter{} << i).GetHash();
        dmn->pdmnState = std::make_shared<CDeterministicMNState>();
        quorum.members.push_back({dmn, std::make_shared<const CAttestationKey>(keys[i % keys.size()])});
    }
    return quorum;
}

void MldsaKeyGen(benchmark::Bench& bench)
{
    uint32_t n{0};
    bench.run([&] {
        const MldsaKey key{MakeMldsaKey(n++)};
        ankerl::nanobench::doNotOptimizeAway(key.pubkey.data());
    });
}

void MldsaSignBench(benchmark::Bench& bench)
{
    const MldsaKey key{MakeMldsaKey(1)};
    uint32_t n{0};
    // The number of rejection rounds, and with it the time, depends on the message.
    bench.minEpochIterations(200).run([&] {
        const auto sig{MldsaSign(key, (HashWriter{} << n++).GetHash())};
        ankerl::nanobench::doNotOptimizeAway(sig.data());
    });
}

void MldsaVerifyBench(benchmark::Bench& bench)
{
    const MldsaKey key{MakeMldsaKey(1)};
    const auto sig{MldsaSign(key, BLOCK)};
    bench.run([&] {
        const bool ok{mldsa65::Verify(key.pubkey, HashBytes(BLOCK), Context(), sig)};
        assert(ok);
    });
}

void XmssKeyGen(benchmark::Bench& bench, int height)
{
    // One thread: this is the CPU time of the tree, which threads only divide.
    bench.epochs(1).epochIterations(1).run([&] {
        const XmssKey key{height, /*threads=*/1};
        ankerl::nanobench::doNotOptimizeAway(key.pubkey.data());
    });
}

void XmssSign(benchmark::Bench& bench, int height)
{
    const XmssKey key{height, /*threads=*/4};
    uint32_t leaf{XMSS_MANAGEMENT_LEAVES};
    bench.run([&] {
        const auto sig{key.Sign(leaf, BLOCK)};
        leaf = XMSS_MANAGEMENT_LEAVES + (leaf + 1) % 512;
        ankerl::nanobench::doNotOptimizeAway(sig.data());
    });
}

/** Verification walks the same hash chains whether or not the signature is valid, and
 *  compares the root last. So the taller trees are measured with a signature that is not
 *  valid, which spares computing their keys. */
void XmssVerify(benchmark::Bench& bench, int height)
{
    std::vector<uint8_t> pubkey, sig;
    bool expect{false};
    if (height == 10) {
        const XmssKey key{height, /*threads=*/4};
        pubkey = key.pubkey;
        sig = key.Sign(XMSS_MANAGEMENT_LEAVES, BLOCK);
        expect = true;
    } else {
        pubkey = xmss::MakePubKey(height, std::vector<uint8_t>(xmss::SEED_SIZE, 0x5a), std::vector<uint8_t>(32, 0x11));
        sig.assign(xmss::SigSize(height), 0x33);
        sig[0] = 0;
        sig[1] = 0;
    }
    bench.run([&] {
        const bool ok{xmss::Verify(pubkey, HashBytes(BLOCK), sig)};
        assert(ok == expect);
    });
}

void CertVerifyMldsa(benchmark::Bench& bench, int size, int threshold)
{
    std::vector<MldsaKey> secrets;
    std::vector<CAttestationKey> keys;
    for (int i = 0; i < size; ++i) {
        secrets.push_back(MakeMldsaKey(i));
        keys.emplace_back(static_cast<uint8_t>(Scheme::MLDSA65), 0, secrets.back().pubkey);
    }
    const Quorum quorum{MakeQuorum(Scheme::MLDSA65, size, threshold, keys)};
    CChainLockCert cert;
    cert.scheme = quorum.scheme;
    cert.nHeight = HEIGHT;
    cert.blockHash = BLOCK;
    cert.signers.assign(size, false);
    const uint256 msg{AttestationHash(CHAIN_ID, HEIGHT, BLOCK)};
    for (int i = 0; i < threshold; ++i) {
        cert.signers[i] = true;
        cert.sigs.push_back(MldsaSign(secrets[i], msg));
    }
    bench.run([&] {
        const CertError result{VerifyCertificate(cert, quorum, CHAIN_ID)};
        assert(result == CertError::OK);
    });
}

/** Every member holds the same XMSS key here: the verifier does not notice, it checks each
 *  signature on its own, and one tree is computed instead of a hundred. */
void CertVerifyXmss(benchmark::Bench& bench, int size, int threshold)
{
    const XmssKey key{10, /*threads=*/4};
    const CAttestationKey registered{static_cast<uint8_t>(Scheme::XMSS), CYCLE, key.pubkey};
    const Quorum quorum{MakeQuorum(Scheme::XMSS, size, threshold, {registered})};
    CChainLockCert cert;
    cert.scheme = quorum.scheme;
    cert.nHeight = HEIGHT;
    cert.blockHash = BLOCK;
    cert.signers.assign(size, false);
    const auto sig{key.Sign(*registered.LeafForHeight(HEIGHT), AttestationHash(CHAIN_ID, HEIGHT, BLOCK))};
    for (int i = 0; i < threshold; ++i) {
        cert.signers[i] = true;
        cert.sigs.push_back(sig);
    }
    bench.run([&] {
        const CertError result{VerifyCertificate(cert, quorum, CHAIN_ID)};
        assert(result == CertError::OK);
    });
}

void SelectFrom(benchmark::Bench& bench, int masternodes)
{
    CDeterministicMNList list;
    std::vector<uint8_t> pubkey(xmss::PUBKEY_SIZE, 0x22);
    pubkey[0] = pubkey[1] = pubkey[2] = 0;
    pubkey[3] = 3;
    for (int i = 0; i < masternodes; ++i) {
        const uint256 protx{(HashWriter{} << std::string{"bench"} << i).GetHash()};
        auto state{std::make_shared<CDeterministicMNState>()};
        state->netInfo = NetInfoInterface::MakeNetInfo(state->nVersion);
        WriteLE32(state->keyIDOwner.begin(), i + 1);
        state->UpdateConfirmedHash(protx, (HashWriter{} << protx).GetHash());
        WriteLE32(pubkey.data() + 8, i);
        state->attKeys.Set(CAttestationKey{static_cast<uint8_t>(Scheme::XMSS), 0, pubkey});
        auto mn{std::make_shared<CDeterministicMN>(i)};
        mn->proTxHash = protx;
        mn->collateralOutpoint = COutPoint{protx, 0};
        mn->pdmnState = state;
        list.AddMN(mn);
    }
    const uint256 modifier{QuorumModifier(Consensus::PQ_100_75.type, BLOCK)};
    bench.minEpochIterations(20).run([&] {
        const auto members{SelectMembers(Consensus::PQ_100_75, static_cast<uint8_t>(Scheme::XMSS), list, modifier, CYCLE)};
        assert(members.size() == 100);
    });
}
} // namespace

static void PQAttest_MLDSA65_KeyGen(benchmark::Bench& bench) { MldsaKeyGen(bench); }
static void PQAttest_MLDSA65_Sign(benchmark::Bench& bench) { MldsaSignBench(bench); }
static void PQAttest_MLDSA65_Verify(benchmark::Bench& bench) { MldsaVerifyBench(bench); }
static void PQAttest_XMSS_KeyGen_h10(benchmark::Bench& bench) { XmssKeyGen(bench, 10); }
static void PQAttest_XMSS_KeyGen_h16(benchmark::Bench& bench) { XmssKeyGen(bench, 16); }
static void PQAttest_XMSS_KeyGen_h20(benchmark::Bench& bench) { XmssKeyGen(bench, 20); }
static void PQAttest_XMSS_Sign_h10(benchmark::Bench& bench) { XmssSign(bench, 10); }
static void PQAttest_XMSS_Sign_h16(benchmark::Bench& bench) { XmssSign(bench, 16); }
static void PQAttest_XMSS_Verify_h10(benchmark::Bench& bench) { XmssVerify(bench, 10); }
static void PQAttest_XMSS_Verify_h16(benchmark::Bench& bench) { XmssVerify(bench, 16); }
static void PQAttest_XMSS_Verify_h20(benchmark::Bench& bench) { XmssVerify(bench, 20); }
static void PQAttest_CertVerify_MLDSA65_3of4(benchmark::Bench& bench) { CertVerifyMldsa(bench, 4, 3); }
static void PQAttest_CertVerify_MLDSA65_9of12(benchmark::Bench& bench) { CertVerifyMldsa(bench, 12, 9); }
static void PQAttest_CertVerify_MLDSA65_38of50(benchmark::Bench& bench) { CertVerifyMldsa(bench, 50, 38); }
static void PQAttest_CertVerify_MLDSA65_75of100(benchmark::Bench& bench) { CertVerifyMldsa(bench, 100, 75); }
static void PQAttest_CertVerify_MLDSA65_240of400(benchmark::Bench& bench) { CertVerifyMldsa(bench, 400, 240); }
static void PQAttest_CertVerify_XMSS_3of4(benchmark::Bench& bench) { CertVerifyXmss(bench, 4, 3); }
static void PQAttest_CertVerify_XMSS_9of12(benchmark::Bench& bench) { CertVerifyXmss(bench, 12, 9); }
static void PQAttest_CertVerify_XMSS_38of50(benchmark::Bench& bench) { CertVerifyXmss(bench, 50, 38); }
static void PQAttest_CertVerify_XMSS_75of100(benchmark::Bench& bench) { CertVerifyXmss(bench, 100, 75); }
static void PQAttest_CertVerify_XMSS_240of400(benchmark::Bench& bench) { CertVerifyXmss(bench, 400, 240); }
static void PQAttest_SelectQuorum_100of3000(benchmark::Bench& bench) { SelectFrom(bench, 3000); }

BENCHMARK(PQAttest_MLDSA65_KeyGen, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_MLDSA65_Sign, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_MLDSA65_Verify, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_XMSS_KeyGen_h10, benchmark::PriorityLevel::HIGH)
// Minutes of CPU time each: only when asked for by name or with -priority-level=low
BENCHMARK(PQAttest_XMSS_KeyGen_h16, benchmark::PriorityLevel::LOW)
BENCHMARK(PQAttest_XMSS_KeyGen_h20, benchmark::PriorityLevel::LOW)
BENCHMARK(PQAttest_XMSS_Sign_h10, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_XMSS_Sign_h16, benchmark::PriorityLevel::LOW)
BENCHMARK(PQAttest_XMSS_Verify_h10, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_XMSS_Verify_h16, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_XMSS_Verify_h20, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_MLDSA65_3of4, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_MLDSA65_9of12, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_MLDSA65_38of50, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_MLDSA65_75of100, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_MLDSA65_240of400, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_XMSS_3of4, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_XMSS_9of12, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_XMSS_38of50, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_XMSS_75of100, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_CertVerify_XMSS_240of400, benchmark::PriorityLevel::HIGH)
BENCHMARK(PQAttest_SelectQuorum_100of3000, benchmark::PriorityLevel::HIGH)

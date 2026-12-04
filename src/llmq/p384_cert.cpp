// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/p384_cert.h>

#include <hash.h>
#include <saltedhasher.h>
#include <sync.h>
#include <unordered_lru_cache.h>

#include <util/threadnames.h>

#include <array>
#include <atomic>
#include <optional>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

namespace llmq {
namespace {
GlobalMutex g_remembered_mutex;
Uint256LruHashMap<bool, 4096> g_remembered GUARDED_BY(g_remembered_mutex);
//! Enough for the member signatures of the commitments of several of the largest quorums
Uint256LruHashMap<bool, 8192> g_remembered_member_sigs GUARDED_BY(g_remembered_mutex);
//! Single evaluations that verified: those of the certificates of some tens of the largest quorums
Uint256LruHashMap<bool, 16384> g_remembered_evals GUARDED_BY(g_remembered_mutex);
//! What verified of final commitments, in memories of its own: a commitment is verified when
//! it is relayed and again in its block some blocks later, and the certificates of the traffic
//! in between must not push it out (a block is connected under cs_main).
Uint256LruHashMap<bool, 1024> g_remembered_commitments GUARDED_BY(g_remembered_mutex);
Uint256LruHashMap<bool, 16384> g_remembered_commitment_evals GUARDED_BY(g_remembered_mutex);
Uint256LruHashMap<std::shared_ptr<const tvrf::QuorumKey>, 64> g_quorum_keys GUARDED_BY(g_remembered_mutex);

//! The public shares of a quorum key that have been derived
struct PublicShares {
    Mutex mutex;
    std::vector<std::optional<p384::Point>> shares GUARDED_BY(mutex);
};
//! (for more keys than the quorums that sign at one time on any network: the first evaluation
//! of what a peer sends is checked against a share, which costs a multiplication per coefficient
//! to derive, and is not to be derived again for each peer)
Uint256LruHashMap<std::shared_ptr<PublicShares>, 512> g_public_shares GUARDED_BY(g_remembered_mutex);

uint256 CertificateCheckId(const tvrf::QuorumKey& key, const uint256& msg, const tvrf::LazyCertificate& cert)
{
    return (HashWriter{} << std::string{"p384-certificate"} << key.Id() << msg << cert).GetHash();
}

uint256 MemberSigCheckId(const P384MemberSig& member_sig, const uint256& hash)
{
    return (HashWriter{} << std::string{"p384-member-sig"} << member_sig.pubkey << hash << member_sig.sig).GetHash();
}

uint256 EvalCheckId(const uint256& key_id, const uint256& msg, uint16_t member, Span<const uint8_t> eval)
{
    return (HashWriter{} << std::string{"p384-eval"} << key_id << msg << member << eval).GetHash();
}

//! The positions of `ids` that neither `remembered` nor `work` holds
template <typename Cache>
std::vector<size_t> Unknown(Cache& remembered, Span<const uint256> ids, const P384CommitmentWork* work)
    EXCLUSIVE_LOCKS_REQUIRED(g_remembered_mutex)
{
    std::vector<size_t> unknown;
    for (size_t i{0}; i < ids.size(); ++i) {
        if (!remembered.exists(ids[i]) && (work == nullptr || work->passed.count(ids[i]) == 0)) unknown.push_back(i);
    }
    return unknown;
}
} // namespace

p384::Point P384PublicShare(const tvrf::QuorumKey& key, size_t index)
{
    assert(index < key.Members());
    std::shared_ptr<PublicShares> of_key;
    {
        LOCK(g_remembered_mutex);
        if (!g_public_shares.get(key.Id(), of_key)) {
            of_key = std::make_shared<PublicShares>();
            WITH_LOCK(of_key->mutex, of_key->shares.resize(key.Members()));
            g_public_shares.insert(key.Id(), of_key);
        }
    }
    if (const auto known{WITH_LOCK(of_key->mutex, return of_key->shares[index])}) return *known;
    // Derived without a lock. Two threads that both miss it derive the same point.
    const p384::Point share{tvrf::EvalVerificationVector(key.VerificationVector(), index)};
    WITH_LOCK(of_key->mutex, of_key->shares[index] = share);
    return share;
}

bool P384CheckAll(size_t count, const std::function<bool(size_t i, size_t thread)>& check)
{
    if (count == 0) return true;
    // The first check is made alone: what somebody made up fails there, at the cost of one
    // check, and only what passes it is worth threads
    if (!check(0, 0)) return false;
    std::atomic<size_t> next{1};
    std::atomic<bool> passed{true};
    const auto run{[&](size_t thread) {
        for (size_t i{next++}; i < count && passed; i = next++) {
            if (!check(i, thread)) passed = false;
        }
    }};
    // A check is a few milliseconds of work: a thread is worth starting for two of them
    std::vector<std::thread> helpers;
    for (size_t thread{1}; thread < std::min(count / 2, P384_CHECK_THREADS); ++thread) {
        try {
            helpers.emplace_back([&run, thread] {
                util::ThreadRename("p384-check");
                run(thread);
            });
        } catch (const std::system_error&) {
            // No thread to be had: the ones there are do the work
            break;
        }
    }
    run(0);
    for (auto& helper : helpers) helper.join();
    return passed;
}

bool P384CheckCommitmentOnce(const uint256& check_id, const std::function<bool()>& verify)
{
    if (WITH_LOCK(g_remembered_mutex, return g_remembered_commitments.exists(check_id))) return true;
    if (!verify()) return false;
    WITH_LOCK(g_remembered_mutex, g_remembered_commitments.insert(check_id, true));
    return true;
}

P384CertVerdict CheckP384Certificate(const tvrf::QuorumKey& key, const uint256& msg, const tvrf::LazyCertificate& cert)
{
    if (!cert.HasShape(key.Members(), key.Threshold())) return P384CertVerdict::REFUSED;
    const uint256 check_id{CertificateCheckId(key, msg, cert)};
    if (WITH_LOCK(g_remembered_mutex, return g_remembered.exists(check_id))) return P384CertVerdict::VALID;
    const auto indexes{cert.SignerIndexes()};
    std::optional<tvrf::MessageContext> ctx;
    for (size_t i{0}; i < indexes.size(); ++i) {
        // An evaluation that verified is remembered by itself, so a certificate that differs from
        // a known one in one evaluation costs that one
        const uint256 eval_id{EvalCheckId(key.Id(), msg, indexes[i], cert.EvalBytes(i))};
        if (WITH_LOCK(g_remembered_mutex, return g_remembered_evals.exists(eval_id))) continue;
        if (!ctx) ctx.emplace(msg);
        const auto eval{cert.DecodeEval(i)};
        if (!eval || !tvrf::VerifyPartial(P384PublicShare(key, indexes[i]), *ctx, *eval)) {
            return i == 0 ? P384CertVerdict::REFUSED : P384CertVerdict::CRAFTED;
        }
        WITH_LOCK(g_remembered_mutex, g_remembered_evals.insert(eval_id, true));
    }
    WITH_LOCK(g_remembered_mutex, g_remembered.insert(check_id, true));
    return P384CertVerdict::VALID;
}

bool VerifyP384Certificate(const tvrf::QuorumKey& key, const uint256& msg, const tvrf::LazyCertificate& cert)
{
    return CheckP384Certificate(key, msg, cert) == P384CertVerdict::VALID;
}

bool VerifyP384MemberSigs(Span<const P384MemberSig> sigs, const uint256& hash, P384CommitmentWork* work)
{
    std::vector<uint256> ids;
    ids.reserve(sigs.size());
    for (const auto& member_sig : sigs) ids.push_back(MemberSigCheckId(member_sig, hash));
    const auto unknown{WITH_LOCK(g_remembered_mutex, return Unknown(g_remembered_member_sigs, ids, work))};
    std::atomic<size_t> verified{0};
    const bool passed{P384CheckAll(unknown.size(), [&](size_t i, size_t) {
        const auto& member_sig{sigs[unknown[i]]};
        if (!tvrf::VerifyEcdsa(member_sig.pubkey, hash, member_sig.sig)) return false;
        LOCK(g_remembered_mutex);
        g_remembered_member_sigs.insert(ids[unknown[i]], true);
        if (work != nullptr) work->passed.insert(ids[unknown[i]]);
        ++verified;
        return true;
    })};
    if (work != nullptr) work->member_sigs += verified;
    return passed;
}

size_t CountUnknownP384MemberSigs(Span<const P384MemberSig> sigs, const uint256& hash, const P384CommitmentWork* work)
{
    std::vector<uint256> ids;
    ids.reserve(sigs.size());
    for (const auto& member_sig : sigs) ids.push_back(MemberSigCheckId(member_sig, hash));
    return WITH_LOCK(g_remembered_mutex, return Unknown(g_remembered_member_sigs, ids, work).size());
}

bool VerifyP384CommitmentCertificate(const tvrf::QuorumKey& key, const uint256& msg, const tvrf::LazyCertificate& cert,
                                     P384CommitmentWork* work)
{
    if (!cert.HasShape(key.Members(), key.Threshold())) return false;
    const auto members{cert.SignerIndexes()};
    std::vector<uint256> ids;
    ids.reserve(members.size());
    for (size_t i{0}; i < members.size(); ++i) ids.push_back(EvalCheckId(key.Id(), msg, members[i], cert.EvalBytes(i)));
    const auto unknown{WITH_LOCK(g_remembered_mutex, return Unknown(g_remembered_commitment_evals, ids, work))};
    // (a context is not for several threads)
    std::array<std::optional<tvrf::MessageContext>, P384_CHECK_THREADS> contexts;
    std::atomic<size_t> verified{0};
    const bool passed{P384CheckAll(unknown.size(), [&](size_t i, size_t thread) {
        const size_t position{unknown[i]};
        const auto eval{cert.DecodeEval(position)};
        auto& ctx{contexts[thread]};
        if (!ctx) ctx.emplace(msg);
        if (!eval || !tvrf::VerifyPartial(P384PublicShare(key, members[position]), *ctx, *eval)) return false;
        LOCK(g_remembered_mutex);
        g_remembered_commitment_evals.insert(ids[position], true);
        if (work != nullptr) work->passed.insert(ids[position]);
        ++verified;
        return true;
    })};
    if (work != nullptr) work->evals += verified;
    return passed;
}

size_t CountUnknownP384CommitmentEvals(const uint256& key_id, const uint256& msg, const tvrf::LazyCertificate& cert,
                                       const P384CommitmentWork* work)
{
    const auto members{cert.SignerIndexes()};
    std::vector<uint256> ids;
    ids.reserve(members.size());
    for (size_t i{0}; i < members.size(); ++i) ids.push_back(EvalCheckId(key_id, msg, members[i], cert.EvalBytes(i)));
    return WITH_LOCK(g_remembered_mutex, return Unknown(g_remembered_commitment_evals, ids, work).size());
}

void P384ForgetChecks()
{
    P384ForgetCertificateChecks();
    LOCK(g_remembered_mutex);
    g_remembered_member_sigs.clear();
    g_remembered_commitments.clear();
    g_remembered_commitment_evals.clear();
}

void P384ForgetCertificateChecks()
{
    LOCK(g_remembered_mutex);
    g_remembered.clear();
    g_remembered_evals.clear();
}

uint256 P384QuorumKeyId(const tvrf::LazyPoints& vvec, size_t members)
{
    return (HashWriter{} << vvec.Hash() << uint64_t{members}).GetHash();
}

std::shared_ptr<const tvrf::QuorumKey> SharedP384QuorumKey(const std::vector<p384::Point>& vvec, size_t members)
{
    // The id is a hash of the vector and the member count, which fix every public share
    auto key{std::make_shared<const tvrf::QuorumKey>(vvec, members)};
    LOCK(g_remembered_mutex);
    if (std::shared_ptr<const tvrf::QuorumKey> known; g_quorum_keys.get(key->Id(), known)) return known;
    g_quorum_keys.insert(key->Id(), key);
    return key;
}

std::shared_ptr<const tvrf::QuorumKey> SharedP384QuorumKey(const tvrf::LazyPoints& vvec, size_t members)
{
    if (vvec.empty() || members > tvrf::MAX_MEMBERS) return nullptr;
    {
        const uint256 id{P384QuorumKeyId(vvec, members)};
        LOCK(g_remembered_mutex);
        if (std::shared_ptr<const tvrf::QuorumKey> known; g_quorum_keys.get(id, known)) return known;
    }
    const auto points{vvec.Decode()};
    return points ? SharedP384QuorumKey(*points, members) : nullptr;
}

} // namespace llmq

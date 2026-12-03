// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/p384_cert.h>

#include <hash.h>
#include <saltedhasher.h>
#include <sync.h>
#include <unordered_lru_cache.h>

#include <string>

namespace llmq {
namespace {
GlobalMutex g_remembered_mutex;
Uint256LruHashMap<bool, 4096> g_remembered GUARDED_BY(g_remembered_mutex);
//! Enough for the member signatures of the commitments of several of the largest quorums
Uint256LruHashMap<bool, 8192> g_remembered_member_sigs GUARDED_BY(g_remembered_mutex);
Uint256LruHashMap<std::shared_ptr<const tvrf::QuorumKey>, 64> g_quorum_keys GUARDED_BY(g_remembered_mutex);

uint256 CertificateCheckId(const tvrf::QuorumKey& key, const uint256& msg, const tvrf::Certificate& cert)
{
    return (HashWriter{} << std::string{"p384-certificate"} << key.Id() << msg << cert).GetHash();
}
} // namespace

bool IsP384CheckRemembered(const uint256& check_id)
{
    LOCK(g_remembered_mutex);
    return g_remembered.exists(check_id);
}

void RememberP384Check(const uint256& check_id)
{
    LOCK(g_remembered_mutex);
    g_remembered.insert(check_id, true);
}

bool VerifyP384Certificate(const tvrf::QuorumKey& key, const uint256& msg, const tvrf::Certificate& cert)
{
    const uint256 check_id{CertificateCheckId(key, msg, cert)};
    if (IsP384CheckRemembered(check_id)) return true;
    if (!tvrf::VerifyCertificate(key, msg, cert)) return false;
    RememberP384Check(check_id);
    return true;
}

bool VerifyP384MemberSig(const p384::Point& pubkey, const uint256& hash, const tvrf::EcdsaSig& sig)
{
    const uint256 check_id{(HashWriter{} << std::string{"p384-member-sig"} << pubkey << hash << sig).GetHash()};
    if (WITH_LOCK(g_remembered_mutex, return g_remembered_member_sigs.exists(check_id))) return true;
    if (!tvrf::VerifyEcdsa(pubkey, hash, sig)) return false;
    WITH_LOCK(g_remembered_mutex, g_remembered_member_sigs.insert(check_id, true));
    return true;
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

void NoteVerifiedP384Certificate(const tvrf::QuorumKey& key, const uint256& msg, const tvrf::Certificate& cert)
{
    RememberP384Check(CertificateCheckId(key, msg, cert));
}

} // namespace llmq

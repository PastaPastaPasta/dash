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

uint256 CertificateCheckId(const tvrf::QuorumKey& key, const uint256& msg, const tvrf::LazyCertificate& cert)
{
    return (HashWriter{} << std::string{"p384-certificate"} << key.Id() << msg << cert).GetHash();
}
} // namespace

bool P384CheckOnce(const uint256& check_id, const std::function<bool()>& verify)
{
    if (WITH_LOCK(g_remembered_mutex, return g_remembered.exists(check_id))) return true;
    if (!verify()) return false;
    WITH_LOCK(g_remembered_mutex, g_remembered.insert(check_id, true));
    return true;
}

P384CertVerdict CheckP384Certificate(const tvrf::QuorumKey& key, const uint256& msg, const tvrf::LazyCertificate& cert)
{
    if (!cert.HasShape(key.Members(), key.Threshold())) return P384CertVerdict::REFUSED;
    const uint256 check_id{CertificateCheckId(key, msg, cert)};
    if (WITH_LOCK(g_remembered_mutex, return g_remembered.exists(check_id))) return P384CertVerdict::VALID;
    const tvrf::MessageContext ctx{msg};
    const auto indexes{cert.SignerIndexes()};
    for (size_t i{0}; i < indexes.size(); ++i) {
        const auto eval{cert.DecodeEval(i)};
        if (!eval || !tvrf::VerifyPartial(key.PublicShare(indexes[i]), ctx, *eval)) {
            return i == 0 ? P384CertVerdict::REFUSED : P384CertVerdict::CRAFTED;
        }
    }
    WITH_LOCK(g_remembered_mutex, g_remembered.insert(check_id, true));
    return P384CertVerdict::VALID;
}

bool VerifyP384Certificate(const tvrf::QuorumKey& key, const uint256& msg, const tvrf::LazyCertificate& cert)
{
    return CheckP384Certificate(key, msg, cert) == P384CertVerdict::VALID;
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

std::shared_ptr<const tvrf::QuorumKey> SharedP384QuorumKey(const tvrf::LazyPoints& vvec, size_t members)
{
    if (vvec.empty() || members > tvrf::MAX_MEMBERS) return nullptr;
    {
        // tvrf::QuorumKey::Id() of the decoded vector
        const uint256 id{(HashWriter{} << vvec.Hash() << uint64_t{members}).GetHash()};
        LOCK(g_remembered_mutex);
        if (std::shared_ptr<const tvrf::QuorumKey> known; g_quorum_keys.get(id, known)) return known;
    }
    const auto points{vvec.Decode()};
    return points ? SharedP384QuorumKey(*points, members) : nullptr;
}

} // namespace llmq

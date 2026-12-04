// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_SIGNING_H
#define BITCOIN_LLMQ_SIGNING_H

#include <bls/bls.h>
#include <llmq/params.h>
#include <llmq/types.h>
#include <net_types.h>
#include <random.h>
#include <saltedhasher.h>
#include <hash.h>
#include <sync.h>
#include <tvrf/lazy.h>
#include <unordered_lru_cache.h>

#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <variant>

class Chainstate;
class ChainstateManager;
class DataStream;
class CDBBatch;
class CDBWrapper;
class CInv;
class CTransaction;
struct RPCResult;
namespace util {
struct DbWrapperParams;
} // namespace util

class UniValue;
using CTransactionRef = std::shared_ptr<const CTransaction>;

namespace llmq {

using RecoveredSigResult = std::variant<std::monostate, CInv, CTransactionRef>;

class CQuorumManager;
class CSigSharesManager;
class SignHash;

class CSigBase
{
protected:
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    uint256 id;
    uint256 msgHash;

    CSigBase(Consensus::LLMQType llmqType, const uint256& quorumHash, const uint256& id, const uint256& msgHash)
            : llmqType(llmqType), quorumHash(quorumHash), id(id), msgHash(msgHash) {};
    CSigBase() = default;

public:
    [[nodiscard]] constexpr Consensus::LLMQType getLlmqType() const { return llmqType; }

    [[nodiscard]] constexpr auto getQuorumHash() const -> const uint256& {
        return quorumHash;
    }

    [[nodiscard]] constexpr auto getId() const -> const uint256& {
        return id;
    }

    [[nodiscard]] constexpr auto getMsgHash() const -> const uint256& {
        return msgHash;
    }

    [[nodiscard]] SignHash buildSignHash() const;
};

class CRecoveredSig : virtual public CSigBase
{
public:
    const CBLSLazySignature sig;
    //! What a P-384 quorum produces in place of sig: the partial evaluations of a threshold of members
    const std::shared_ptr<const tvrf::LazyCertificate> p384Cert;
    //! Only in memory: the commitment (hash of the verification vector) of the quorum whose key
    //! p384Cert was made or verified under, set by whoever did that. A reorganisation can mine
    //! another commitment for the quorum hash; CRecoveredSigsDb::WriteRecoveredSig compares.
    mutable uint256 p384Commitment;

    CRecoveredSig() = default;

    CRecoveredSig(Consensus::LLMQType _llmqType, const uint256& _quorumHash, const uint256& _id, const uint256& _msgHash, const CBLSLazySignature& _sig) :
                  CSigBase(_llmqType, _quorumHash, _id, _msgHash), sig(_sig) {UpdateHash();};
    CRecoveredSig(Consensus::LLMQType _llmqType, const uint256& _quorumHash, const uint256& _id,
                  const uint256& _msgHash, const CBLSSignature& _sig) :
        CSigBase(_llmqType, _quorumHash, _id, _msgHash)
    {
        const_cast<CBLSLazySignature&>(sig).Set(_sig);
        UpdateHash();
    };
    CRecoveredSig(Consensus::LLMQType _llmqType, const uint256& _quorumHash, const uint256& _id,
                  const uint256& _msgHash, const tvrf::LazyCertificate& cert, const uint256& p384_commitment) :
        CSigBase(_llmqType, _quorumHash, _id, _msgHash),
        p384Cert(std::make_shared<const tvrf::LazyCertificate>(cert)),
        p384Commitment(p384_commitment)
    {
        UpdateHash();
    }

    [[nodiscard]] bool IsP384() const { return Consensus::UsesP384Form(llmqType); }

private:
    // only in-memory
    uint256 hash;

    void UpdateHash()
    {
        if (IsP384()) {
            // Any threshold of members makes a certificate, so there are many for one request.
            // All of them are the same recovered signature and share one hash, which keeps a node
            // from fetching and relaying each variant.
            hash = (HashWriter{} << std::string{"p384-recovered-sig"} << llmqType << quorumHash << id << msgHash).GetHash();
            return;
        }
        hash = ::SerializeHash(*this);
    }

public:
    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << llmqType << quorumHash << id << msgHash;
        if (IsP384()) {
            s << (p384Cert ? *p384Cert : tvrf::LazyCertificate{});
        } else {
            s << sig;
        }
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> const_cast<Consensus::LLMQType&>(llmqType) >> const_cast<uint256&>(quorumHash) >> const_cast<uint256&>(id) >>
            const_cast<uint256&>(msgHash);
        if (IsP384()) {
            auto cert{std::make_shared<tvrf::LazyCertificate>()};
            s >> *cert;
            const_cast<std::shared_ptr<const tvrf::LazyCertificate>&>(p384Cert) = std::move(cert);
        } else {
            s >> const_cast<CBLSLazySignature&>(sig);
        }
        UpdateHash();
    }

    const uint256& GetHash() const
    {
        assert(!hash.IsNull());
        return hash;
    }

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson() const;
};

class CRecoveredSigsDb
{
private:
    std::unique_ptr<CDBWrapper> db{nullptr};

    // Serialize index mutations with cache lookups and invalidation.
    mutable Mutex cs_cache;
    mutable unordered_lru_cache<std::pair<Consensus::LLMQType, uint256>, bool, StaticSaltedHasher, 30000> hasSigForIdCache GUARDED_BY(cs_cache);
    mutable Uint256LruHashMap<bool, 30000> hasSigForSessionCache GUARDED_BY(cs_cache);
    mutable Uint256LruHashMap<bool, 30000> hasSigForHashCache GUARDED_BY(cs_cache);
    // Legacy marker values only appear after a downgrade, which needs a restart, so one bounded scan per
    // process adopts them all. A prefix is dropped once scanned through.
    std::unordered_map<std::string, uint256> m_legacy_scan_resume GUARDED_BY(cs_cache){{"rs_h", {}}, {"rs_s", {}}};

public:
    explicit CRecoveredSigsDb(const util::DbWrapperParams& db_params);
    ~CRecoveredSigsDb();

    bool HasRecoveredSig(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash) const;
    bool HasRecoveredSigForId(Consensus::LLMQType llmqType, const uint256& id) const EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool HasRecoveredSigForSession(const uint256& signHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool HasRecoveredSigForHash(const uint256& hash) const EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    bool GetRecoveredSigByHash(const uint256& hash, CRecoveredSig& ret) const;
    bool GetRecoveredSigById(Consensus::LLMQType llmqType, const uint256& id, CRecoveredSig& ret) const;
    bool GetRecoveredSig(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash, CRecoveredSig& ret) const;
    //! @return false for the certificate of a P-384 quorum that was made under another commitment
    //! than the chain has for the quorum (see SetP384Commitment); nothing is written then
    [[nodiscard]] bool WriteRecoveredSig(const CRecoveredSig& recSig) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    void TruncateRecoveredSig(Consensus::LLMQType llmqType, const uint256& id) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);
    /**
     * The chain has mined the commitment with this verification vector hash for a P-384 quorum.
     * The recovered signatures of a P-384 quorum are certificates under the key of one
     * commitment. If those held for the quorum were made under another one (a reorganisation
     * mined another commitment for the quorum hash), they are removed in the same write that
     * records the new commitment: they do not verify any more, and held, they would make the node
     * take the request for signed and refuse its signature under the key the chain has. From
     * then on WriteRecoveredSig takes those made under this commitment only, so one that was
     * verified before the change and is written after it is not kept either.
     * @return how many were removed
     */
    size_t SetP384Commitment(Consensus::LLMQType llmqType, const uint256& quorumHash, const uint256& vvecHash)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);

    void CleanupOldRecoveredSigs(int64_t maxAge) EXCLUSIVE_LOCKS_REQUIRED(!cs_cache);

    // votes are removed when the recovered sig is written to the db
    bool HasVotedOnId(Consensus::LLMQType llmqType, const uint256& id) const;
    bool GetVoteForId(Consensus::LLMQType llmqType, const uint256& id, uint256& msgHashRet) const;
    void WriteVoteForId(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash);

    void CleanupOldVotes(int64_t maxAge);

private:
    void MigrateLegacyMarkers(const std::string& prefix) EXCLUSIVE_LOCKS_REQUIRED(cs_cache);
    void CleanupOldMarkers(int64_t maxAge) EXCLUSIVE_LOCKS_REQUIRED(cs_cache);
    void CleanupOldP384Commitments(int64_t maxAge) EXCLUSIVE_LOCKS_REQUIRED(cs_cache);
    int64_t m_p384_commitments_cleaned GUARDED_BY(cs_cache){0};
    void CleanupOldPlatformSigs(int64_t maxAge) EXCLUSIVE_LOCKS_REQUIRED(cs_cache);
    bool ReadRecoveredSig(Consensus::LLMQType llmqType, const uint256& id, CRecoveredSig& ret) const;
    void RemoveRecoveredSig(CDBBatch& batch, Consensus::LLMQType llmqType, const uint256& id)
        EXCLUSIVE_LOCKS_REQUIRED(cs_cache);
};

class CRecoveredSigsListener
{
public:
    virtual ~CRecoveredSigsListener() = default;

    [[nodiscard]] virtual RecoveredSigResult HandleNewRecoveredSig(const CRecoveredSig& recoveredSig) = 0;
};

// Backpressure bounds for the pending (not-yet-verified) recovered sig queue. Verification of an
// incoming recovered sig is deferred to a single worker thread doing batched BLS verification,
// while ingestion happens on the network threads without any crypto cost. Without a bound, a peer
// (or several) can enqueue faster than the queue drains, growing memory without limit. These caps
// bound the queue; over-cap messages are dropped silently (no misbehaviour) since an honest peer
// can legitimately relay recovered sigs faster than we drain them during a burst.
static constexpr size_t MAX_PENDING_RECSIGS_PER_NODE{1000};
static constexpr size_t MAX_PENDING_RECSIGS_TOTAL{10000};

class CSigningManager
{
private:
    CRecoveredSigsDb db;
    const ChainstateManager& m_chainman;
    const int64_t m_max_recsigs_age;

    mutable Mutex cs_pending;
    // Incoming and not verified yet
    std::unordered_map<NodeId, std::list<std::shared_ptr<const CRecoveredSig>>> pendingRecoveredSigs GUARDED_BY(cs_pending);
    // Running total of entries across all of pendingRecoveredSigs, kept in sync with it so the
    // MAX_PENDING_RECSIGS_TOTAL check doesn't need to rescan the map on every incoming message.
    size_t pendingRecoveredSigsCount GUARDED_BY(cs_pending){0};
    Uint256HashMap<std::shared_ptr<const CRecoveredSig>> pendingReconstructedRecoveredSigs GUARDED_BY(cs_pending);

    FastRandomContext rnd GUARDED_BY(cs_pending);

    mutable Mutex cs_listeners;
    std::vector<CRecoveredSigsListener*> recoveredSigsListeners GUARDED_BY(cs_listeners);

public:
    CSigningManager() = delete;
    CSigningManager(const CSigningManager&) = delete;
    CSigningManager& operator=(const CSigningManager&) = delete;
    explicit CSigningManager(const ChainstateManager& chainman, const util::DbWrapperParams& db_params,
                             int64_t max_recsigs_age);
    ~CSigningManager();

    bool AlreadyHave(const CInv& inv) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pending);
    bool GetRecoveredSigForGetData(const uint256& hash, CRecoveredSig& ret) const;

    void VerifyAndProcessRecoveredSig(NodeId from, std::shared_ptr<CRecoveredSig> recovered_sig)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pending);

    // This is called when a recovered signature was was reconstructed from another P2P message and is known to be valid
    // This is the case for example when a signature appears as part of InstantSend or ChainLocks
    void PushReconstructedRecoveredSig(const std::shared_ptr<const CRecoveredSig>& recoveredSig)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pending);

    // This is called when a recovered signature can be safely removed from the DB. This is only safe when some other
    // mechanism prevents possible conflicts. As an example, ChainLocks prevent conflicts in confirmed TXs InstantSend votes
    // This won't completely remove all traces of the recovered sig but instead leave the hash and signHash entries in the
    // DB. This allows AlreadyHave/late-share filtering to keep returning true. Cleanup will later remove the remains
    void TruncateRecoveredSig(Consensus::LLMQType llmqType, const uint256& id);
    /**
     * Called when the chain mines the commitment of a P-384 quorum, see
     * CRecoveredSigsDb::SetP384Commitment. Signatures of the quorum that wait to be verified
     * are verified against the quorum the chain has by then.
     */
    void P384CommitmentMined(Consensus::LLMQType llmqType, const uint256& quorumHash, const uint256& vvecHash);

    // Used by NetSigning:
    [[nodiscard]] Uint256HashMap<std::shared_ptr<const CRecoveredSig>> FetchPendingReconstructed()
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pending);
    [[nodiscard]] bool CollectPendingRecoveredSigsToVerify(
        size_t maxUniqueSessions, std::unordered_map<NodeId, std::list<std::shared_ptr<const CRecoveredSig>>>& retSigShares,
        std::unordered_map<std::pair<Consensus::LLMQType, uint256>, CQuorumCPtr, StaticSaltedHasher>& ret_quorums)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pending);
    // Drop pending (not-yet-verified) recovered sigs queued by this peer (called eagerly by
    // NetSigning::BanNode and finally by PeerManagerImpl::FinalizeNode once a discouraged peer
    // is gone). Does not touch pendingReconstructedRecoveredSigs (local, node id -1).
    void RemoveNode(NodeId node_id) EXCLUSIVE_LOCKS_REQUIRED(!cs_pending);
    [[nodiscard]] std::vector<CRecoveredSigsListener*> GetListeners() const EXCLUSIVE_LOCKS_REQUIRED(!cs_listeners);
    // Returns true if recovered sigs should be send to listeners
    [[nodiscard]] bool ProcessRecoveredSig(const std::shared_ptr<const CRecoveredSig>& recoveredSig)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pending);

private:
    // Used by CSigSharesManager
    CRecoveredSigsDb& GetDb() { return db; }

    // Needed for access to GetDb() and ProcessRecoveredSig()
    friend class CSigSharesManager;

public:
    // public interface
    void RegisterRecoveredSigsListener(CRecoveredSigsListener* l) EXCLUSIVE_LOCKS_REQUIRED(!cs_listeners);
    void UnregisterRecoveredSigsListener(CRecoveredSigsListener* l) EXCLUSIVE_LOCKS_REQUIRED(!cs_listeners);

    bool HasRecoveredSig(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash) const;
    bool HasRecoveredSigForId(Consensus::LLMQType llmqType, const uint256& id) const;
    bool HasRecoveredSigForSession(const uint256& signHash) const;
    // Platform permits multiple messages per request; other quorum types stop after any recovery.
    bool HasRecoveredSigForSigning(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash) const;
    bool GetRecoveredSig(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash,
                         CRecoveredSig& retRecSig) const;
    bool IsConflicting(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash) const;

    bool GetVoteForId(Consensus::LLMQType llmqType, const uint256& id, uint256& msgHashRet) const;

public:
    void Cleanup();
};

template<typename NodesContainer, typename Continue, typename Callback>
void IterateNodesRandom(NodesContainer& nodeStates, Continue&& cont, Callback&& callback, FastRandomContext& rnd)
{
    std::vector<typename NodesContainer::iterator> rndNodes;
    rndNodes.reserve(nodeStates.size());
    for (auto it = nodeStates.begin(); it != nodeStates.end(); ++it) {
        rndNodes.emplace_back(it);
    }
    if (rndNodes.empty()) {
        return;
    }
    Shuffle(rndNodes.begin(), rndNodes.end(), rnd);

    size_t idx = 0;
    while (!rndNodes.empty() && cont()) {
        auto nodeId = rndNodes[idx]->first;
        auto& ns = rndNodes[idx]->second;

        if (callback(nodeId, ns)) {
            idx = (idx + 1) % rndNodes.size();
        } else {
            rndNodes.erase(rndNodes.begin() + idx);
            if (rndNodes.empty()) {
                break;
            }
            idx %= rndNodes.size();
        }
    }
}

bool IsQuorumActive(Consensus::LLMQType llmqType, const CQuorumManager& qman, const uint256& quorumHash);

} // namespace llmq

#endif // BITCOIN_LLMQ_SIGNING_H

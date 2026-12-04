// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_SIGNING_SHARES_H
#define BITCOIN_LLMQ_SIGNING_SHARES_H

#include <bls/bls.h>
#include <bls/bls_batchverifier.h>
#include <evo/types.h>
#include <llmq/params.h>
#include <llmq/signhash.h>
#include <llmq/signing.h>
#include <tvrf/lazy.h>

#include <random.h>
#include <saltedhasher.h>
#include <serialize.h>
#include <sync.h>
#include <uint256.h>
#include <util/check.h>
#include <util/time.h>

#include <atomic>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

class CActiveMasternodeManager;
class ChainstateManager;
class CNode;
class CConnman;
class CSporkManager;

namespace llmq
{
class CSigningManager;

// <signHash, quorumMember>
using SigShareKey = std::pair<uint256, uint16_t>;

constexpr uint32_t UNINITIALIZED_SESSION_ID{std::numeric_limits<uint32_t>::max()};

// The maximum quorum size is also the maximum number of sigs we need to support
constexpr size_t MAX_MSGS_TOTAL_BATCHED_SIGS{Consensus::MAX_LLMQ_SIZE};

class CSigShare : virtual public CSigBase
{
protected:
    uint16_t quorumMember{std::numeric_limits<uint16_t>::max()};
public:
    CBLSLazySignature sigShare;
    //! The share of a member of a P-384 quorum, used in place of sigShare
    std::shared_ptr<const tvrf::LazyPartialEval> p384Share;
    //! The commitment of the quorum that a P-384 share is for: the hash of its verification
    //! vector. A reorganisation can mine another commitment for the same quorum hash, with other
    //! key shares; a share says which one it was made under, so that a node whose chain has the
    //! other one sets it aside instead of taking it for a forgery.
    uint256 p384Commitment;

    SigShareKey key;

    [[nodiscard]] auto getQuorumMember() const {
        return quorumMember;
    }

    CSigShare(Consensus::LLMQType _llmqType, const uint256& _quorumHash, const uint256& _id, const uint256& _msgHash,
              uint16_t _quorumMember, const CBLSLazySignature& _sigShare) :
                    CSigBase(_llmqType, _quorumHash, _id, _msgHash),
                    quorumMember(_quorumMember),
                    sigShare(_sigShare) {};
    CSigShare(Consensus::LLMQType _llmqType, const uint256& _quorumHash, const uint256& _id, const uint256& _msgHash,
              uint16_t _quorumMember, const tvrf::LazyPartialEval& p384_share, const uint256& p384_commitment) :
        CSigBase(_llmqType, _quorumHash, _id, _msgHash),
        quorumMember(_quorumMember),
        p384Share(std::make_shared<const tvrf::LazyPartialEval>(p384_share)),
        p384Commitment(p384_commitment)
    {
    }

    // This should only be used for serialization
    CSigShare() = default;


public:
    void UpdateKey();
    const SigShareKey& GetKey() const
    {
        return key;
    }
    const uint256& GetSignHash() const
    {
        assert(!key.first.IsNull());
        return key.first;
    }

    //! The share of a BLS quorum, as it travels in QSIGSHARE. The share of a P-384 quorum has
    //! its own message (QP384SHARE) and its own form (P384SigShareFormatter).
    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << llmqType << quorumHash << quorumMember << id << msgHash << sigShare;
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> llmqType >> quorumHash >> quorumMember >> id >> msgHash >> sigShare;
        UpdateKey();
    }
    template <typename Stream>
    void SerializeP384(Stream& s) const
    {
        s << llmqType << quorumHash << quorumMember << id << msgHash << *Assert(p384Share) << p384Commitment;
    }
    template <typename Stream>
    void UnserializeP384(Stream& s)
    {
        tvrf::LazyPartialEval eval;
        s >> llmqType >> quorumHash >> quorumMember >> id >> msgHash >> eval >> p384Commitment;
        p384Share = std::make_shared<const tvrf::LazyPartialEval>(eval);
        UpdateKey();
    }
};

//! The wire form of a CSigShare in QP384SHARE
struct P384SigShareFormatter {
    template <typename Stream>
    void Ser(Stream& s, const CSigShare& share) { share.SerializeP384(s); }
    template <typename Stream>
    void Unser(Stream& s, CSigShare& share) { share.UnserializeP384(s); }
};

// Batch entries are keyed by sender as well as SigShareKey. QSIGSHARE is accepted from any peer, so two peers can
// push the same key; with a sender-less key the second push would alias the first entry, letting one peer's share be
// judged in place of the other's (banning an honest sender, or never checking a forged share).
using SigShareBatchVerifier = CBLSBatchVerifier<NodeId, std::pair<NodeId, SigShareKey>>;

void PushSigShareToBatchVerifier(SigShareBatchVerifier& batchVerifier, NodeId from, const CSigShare& sigShare,
                                 const CBLSSignature& sig, const CBLSPublicKey& pubKeyShare);

// Nodes will first announce a signing session with a sessionId to be used in all future P2P messages related to that
// session. We locally keep track of the mapping for each node. We also assign new sessionIds for outgoing sessions
// and send QSIGSESANN messages appropriately. All values except the max value for uint32_t are valid as sessionId
class CSigSesAnn : virtual public CSigBase
{
private:
    uint32_t sessionId{UNINITIALIZED_SESSION_ID};
    //! For a P-384 quorum: the commitment the sender's shares of this session are for, see CSigShare
    uint256 p384Commitment;

public:
    CSigSesAnn(uint32_t _sessionId, Consensus::LLMQType _llmqType, const uint256& _quorumHash, const uint256& _id,
               const uint256& _msgHash, const uint256& p384_commitment = {}) :
        CSigBase(_llmqType, _quorumHash, _id, _msgHash), sessionId(_sessionId), p384Commitment(p384_commitment) {};
    // ONLY FOR SERIALIZATION
    CSigSesAnn() = default;



    [[nodiscard]] auto getSessionId() const {
        return sessionId;
    }
    [[nodiscard]] const uint256& getP384Commitment() const { return p384Commitment; }

    //! The announcement of a session of a BLS quorum, as it travels in QSIGSESANN. The one of
    //! a P-384 quorum has its own message (QP384SESANN) and its own form (P384SigSesAnnFormatter).
    SERIALIZE_METHODS(CSigSesAnn, obj)
    {
        READWRITE(VARINT(obj.sessionId), obj.llmqType, obj.quorumHash, obj.id, obj.msgHash);
    }
    template <typename Stream>
    void SerializeP384(Stream& s) const
    {
        s << VARINT(sessionId) << llmqType << quorumHash << id << msgHash << p384Commitment;
    }
    template <typename Stream>
    void UnserializeP384(Stream& s)
    {
        s >> VARINT(sessionId) >> llmqType >> quorumHash >> id >> msgHash >> p384Commitment;
    }

    [[nodiscard]] std::string ToString() const;
};

class CSigSharesInv
{
public:
    uint32_t sessionId{UNINITIALIZED_SESSION_ID};
    std::vector<bool> inv;

public:
    SERIALIZE_METHODS(CSigSharesInv, obj)
    {
        uint64_t invSize = obj.inv.size();
        READWRITE(VARINT(obj.sessionId), COMPACTSIZE(invSize));
        if (invSize > MAX_MSGS_TOTAL_BATCHED_SIGS) {
            throw std::ios_base::failure("CSigSharesInv::inv size too large");
        }
        autobitset_t bitset = std::make_pair(obj.inv, static_cast<size_t>(invSize));
        READWRITE(AUTOBITSET(bitset));
        SER_READ(obj, obj.inv = bitset.first);
    }

    void Init(size_t size);
    void Set(uint16_t quorumMember, bool v);
    void SetAll(bool v);
    void Merge(const CSigSharesInv& inv2);

    [[nodiscard]] size_t CountSet() const;
    [[nodiscard]] std::string ToString() const;
};

// sent through the message QBSIGSHARES as a vector of multiple batches
class CBatchedSigShares
{
public:
    uint32_t sessionId{UNINITIALIZED_SESSION_ID};
    std::vector<std::pair<uint16_t, CBLSLazySignature>> sigShares;
    //! For a session of a P-384 quorum, in place of sigShares. Such a batch travels in QBP384SHARES.
    std::vector<std::pair<uint16_t, tvrf::LazyPartialEval>> p384Shares;

public:
    SERIALIZE_METHODS(CBatchedSigShares, obj)
    {
        READWRITE(VARINT(obj.sessionId), LIMITED_VECTOR(obj.sigShares, MAX_MSGS_TOTAL_BATCHED_SIGS));
    }

    [[nodiscard]] size_t Count() const { return sigShares.size() + p384Shares.size(); }
    [[nodiscard]] std::string ToInvString() const;
};

//! The wire form of a CSigSesAnn in QP384SESANN
struct P384SigSesAnnFormatter {
    template <typename Stream>
    void Ser(Stream& s, const CSigSesAnn& ann) { ann.SerializeP384(s); }
    template <typename Stream>
    void Unser(Stream& s, CSigSesAnn& ann) { ann.UnserializeP384(s); }
};

//! The wire form of a CBatchedSigShares in QBP384SHARES
struct P384BatchedSigSharesFormatter {
    template <typename Stream>
    void Ser(Stream& s, const CBatchedSigShares& batch)
    {
        s << VARINT(batch.sessionId) << batch.p384Shares;
    }
    template <typename Stream>
    void Unser(Stream& s, CBatchedSigShares& batch)
    {
        s >> VARINT(batch.sessionId) >> LIMITED_VECTOR(batch.p384Shares, MAX_MSGS_TOTAL_BATCHED_SIGS);
    }
};

/**
 * Two-level (signHash -> quorumMember) map with a running entry count, so Size() is O(1)
 * instead of a fold over all sign hash buckets. All structural mutations go through the
 * counted methods; Buckets() is for lookups and in-place value updates only.
 */
template<typename T>
class CountedBucketMap
{
public:
    using BucketMap = Uint256HashMap<std::unordered_map<uint16_t, T>>;

private:
    BucketMap m_data;
    size_t m_num_entries{0};

public:
    BucketMap& Buckets() { return m_data; }
    const BucketMap& Buckets() const { return m_data; }
    [[nodiscard]] size_t Size() const { return m_num_entries; }

    bool Emplace(const SigShareKey& k, const T& v)
    {
        if (!m_data[k.first].emplace(k.second, v).second) {
            return false;
        }
        ++m_num_entries;
        return true;
    }

    void Erase(const SigShareKey& k)
    {
        auto it = m_data.find(k.first);
        if (it == m_data.end()) {
            return;
        }
        m_num_entries -= it->second.erase(k.second);
        if (it->second.empty()) {
            m_data.erase(it);
        }
    }

    void EraseBucket(const uint256& signHash)
    {
        auto it = m_data.find(signHash);
        if (it == m_data.end()) {
            return;
        }
        m_num_entries -= it->second.size();
        m_data.erase(it);
    }

    template<typename F>
    void EraseIf(F&& f)
    {
        for (auto it = m_data.begin(); it != m_data.end(); ) {
            SigShareKey k;
            k.first = it->first;
            for (auto jt = it->second.begin(); jt != it->second.end(); ) {
                k.second = jt->first;
                if (f(k, jt->second)) {
                    jt = it->second.erase(jt);
                    --m_num_entries;
                } else {
                    ++jt;
                }
            }
            if (it->second.empty()) {
                it = m_data.erase(it);
            } else {
                ++it;
            }
        }
    }

    void Clear()
    {
        m_data.clear();
        m_num_entries = 0;
    }
};

template<typename T>
class SigShareMap
{
private:
    CountedBucketMap<T> internalMap;

public:
    bool Add(const SigShareKey& k, const T& v)
    {
        return internalMap.Emplace(k, v);
    }

    void Erase(const SigShareKey& k)
    {
        internalMap.Erase(k);
    }

    void Clear()
    {
        internalMap.Clear();
    }

    [[nodiscard]] bool Has(const SigShareKey& k) const
    {
        auto& m = internalMap.Buckets();
        auto it = m.find(k.first);
        if (it == m.end()) {
            return false;
        }
        return it->second.count(k.second) != 0;
    }

    T* Get(const SigShareKey& k)
    {
        auto& m = internalMap.Buckets();
        auto it = m.find(k.first);
        if (it == m.end()) {
            return nullptr;
        }

        auto jt = it->second.find(k.second);
        if (jt == it->second.end()) {
            return nullptr;
        }

        return &jt->second;
    }

    T& GetOrAdd(const SigShareKey& k)
    {
        T* v = Get(k);
        if (!v) {
            Add(k, T());
            v = Get(k);
        }
        return *v;
    }

    const T* GetFirst() const
    {
        auto& m = internalMap.Buckets();
        if (m.empty()) {
            return nullptr;
        }
        return &m.begin()->second.begin()->second;
    }

    [[nodiscard]] size_t Size() const
    {
        return internalMap.Size();
    }

    [[nodiscard]] size_t CountForSignHash(const uint256& signHash) const
    {
        auto& m = internalMap.Buckets();
        auto it = m.find(signHash);
        if (it == m.end()) {
            return 0;
        }
        return it->second.size();
    }

    [[nodiscard]] bool Empty() const
    {
        return internalMap.Buckets().empty();
    }

    const std::unordered_map<uint16_t, T>* GetAllForSignHash(const uint256& signHash) const
    {
        auto& m = internalMap.Buckets();
        auto it = m.find(signHash);
        if (it == m.end()) {
            return nullptr;
        }
        return &it->second;
    }

    void EraseAllForSignHash(const uint256& signHash)
    {
        internalMap.EraseBucket(signHash);
    }

    template<typename F>
    void EraseIf(F&& f)
    {
        internalMap.EraseIf(f);
    }

    template<typename F>
    void ForEach(F&& f)
    {
        for (auto& p : internalMap.Buckets()) {
            SigShareKey k;
            k.first = p.first;
            for (auto& p2 : p.second) {
                k.second = p2.first;
                f(k, p2.second);
            }
        }
    }
};

class CSigSharesNodeState
{
public:
    // Used to avoid holding locks too long
    struct SessionInfo
    {
        Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
        uint256 quorumHash;
        uint256 id;
        uint256 msgHash;
        llmq::SignHash signHash;

        CQuorumCPtr quorum;
        uint256 recvCommitment;
    };

    struct Session {
        uint32_t recvSessionId{UNINITIALIZED_SESSION_ID};
        uint32_t sendSessionId{UNINITIALIZED_SESSION_ID};

        Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
        uint256 quorumHash;
        uint256 id;
        uint256 msgHash;
        llmq::SignHash signHash;

        CQuorumCPtr quorum;
        //! For a P-384 quorum, the commitment (hash of the verification vector) that the peer
        //! announced the session it sends in for, and the one this node announced its own for.
        //! The shares of a batch name no commitment: they are of the one their sender announced,
        //! whatever commitment the chain of either side has for the quorum by the time they arrive.
        uint256 recvCommitment;
        uint256 sendCommitment;

        CSigSharesInv announced;
        CSigSharesInv requested;
        CSigSharesInv knows;

        bool receivedAnnouncement{false};
    };
    Uint256HashMap<Session> sessions;

    std::unordered_map<uint32_t, Session*> sessionByRecvId;

    SigShareMap<CSigShare> pendingIncomingSigShares;
    SigShareMap<int64_t> requestedSigShares;

    bool banned{false};

    Session& GetOrCreateSessionFromShare(const CSigShare& sigShare);
    Session& GetOrCreateSessionFromAnn(const CSigSesAnn& ann);
    [[nodiscard]] bool CanCreateSessionFromAnn(const CSigSesAnn& ann, size_t maxSessions) const;
    [[nodiscard]] size_t GetSessionCount() const;
    [[nodiscard]] size_t GetSessionCount(Consensus::LLMQType llmqType) const;
    [[nodiscard]] size_t GetAnnouncementSessionCount(Consensus::LLMQType llmqType) const;
    Session* GetSessionBySignHash(const uint256& signHash);
    Session* GetSessionByRecvId(uint32_t sessionId);
    bool GetSessionInfoByRecvId(uint32_t sessionId, SessionInfo& retInfo);

    void RemoveSession(const uint256& signHash);
};

class CSignedSession
{
public:
    CSigShare sigShare;
    CQuorumCPtr quorum;

    int64_t nextAttemptTime{0};
    int attempt{0};
    int sendCount{0};
};

struct PendingSignatureData {
    const CQuorumCPtr quorum;
    const uint256 id;
    const uint256 msgHash;

    PendingSignatureData(CQuorumCPtr quorum, const uint256& id, const uint256& msgHash) :
        quorum(std::move(quorum)),
        id(id),
        msgHash(msgHash)
    {
    }
};

class CSigSharesManager : public llmq::CRecoveredSigsListener
{
private:
    static constexpr int64_t SESSION_NEW_SHARES_TIMEOUT{60};
    static constexpr int64_t SIG_SHARE_REQUEST_TIMEOUT{5};

public:
    // we try to keep total message size below 10k
    static constexpr size_t MAX_MSGS_CNT_QSIGSESANN{100};
    static constexpr size_t MAX_MSGS_CNT_QSIGSHARES{200};
    static constexpr size_t MAX_MSGS_SIG_SHARES{32};

private:
    static constexpr int64_t EXP_SEND_FOR_RECOVERY_TIMEOUT{2000};
    static constexpr int64_t MAX_SEND_FOR_RECOVERY_TIMEOUT{10000};

    mutable Mutex cs;

    SigShareMap<CSigShare> sigShares GUARDED_BY(cs);
    Uint256HashMap<CSignedSession> signedSessions GUARDED_BY(cs);

    // stores time of last receivedSigShare. Used to detect timeouts
    Uint256HashMap<int64_t> timeSeenForSessions GUARDED_BY(cs);

    std::unordered_map<NodeId, CSigSharesNodeState> nodeStates GUARDED_BY(cs);
    SigShareMap<std::pair<NodeId, int64_t>> sigSharesRequested GUARDED_BY(cs);
    SigShareMap<bool> sigSharesQueuedToAnnounce GUARDED_BY(cs);

    Mutex cs_pendingSigns;
    std::vector<PendingSignatureData> pendingSigns GUARDED_BY(cs_pendingSigns);

    FastRandomContext rnd GUARDED_BY(cs);

    CConnman& m_connman;
    const ChainstateManager& m_chainman;
    CSigningManager& sigman;
    const CActiveMasternodeManager& m_mn_activeman;
    const CQuorumManager& qman;
    const CSporkManager& m_sporkman;

    CleanupThrottler<NodeClock> cleanupThrottler;
    std::atomic<uint32_t> recoveredSigsCounter{0};

public:
    CSigSharesManager() = delete;
    CSigSharesManager(const CSigSharesManager&) = delete;
    CSigSharesManager& operator=(const CSigSharesManager&) = delete;
    explicit CSigSharesManager(CConnman& connman, const ChainstateManager& chainman, CSigningManager& _sigman,
                               const CActiveMasternodeManager& mn_activeman, const CQuorumManager& _qman,
                               const CSporkManager& sporkman);
    ~CSigSharesManager() override;

    void RegisterRecoveryInterface() EXCLUSIVE_LOCKS_REQUIRED(!cs);
    void UnregisterRecoveryInterface() EXCLUSIVE_LOCKS_REQUIRED(!cs);

    void AsyncSign(CQuorumCPtr quorum, const uint256& id, const uint256& msgHash)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingSigns, !cs);
    static bool IsQuorumSigningAllowed(const ChainstateManager& chainman);
    std::optional<CSigShare> CreateSigShare(const CQuorum& quorum, const uint256& id, const uint256& msgHash) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
    void ForceReAnnouncement(const CQuorum& quorum, Consensus::LLMQType llmqType, const uint256& id,
                             const uint256& msgHash) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    [[nodiscard]] RecoveredSigResult HandleNewRecoveredSig(const CRecoveredSig& recoveredSig) override
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    static CDeterministicMNCPtr SelectMemberForRecovery(const CQuorum& quorum, const uint256& id, int attempt);
    static std::vector<CDeterministicMNCPtr> GetRecoveryMemberOrder(const CQuorum& quorum, const uint256& id);

    bool AsyncSignIfMember(Consensus::LLMQType llmqType, const uint256& id,
                           const uint256& msgHash, const uint256& quorumHash = uint256(), bool allowReSign = false,
                           bool allowDiffMsgHashSigning = false) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingSigns, !cs);
private:
    std::optional<CSigShare> CreateSigShareForSingleMember(const CQuorum& quorum, const uint256& id, const uint256& msgHash) const;

public:
    // all of these return false when the currently processed message should be aborted (as each message actually contains multiple messages) and ban node
    bool ProcessMessageSigSesAnn(const CNode& pfrom, const CSigSesAnn& ann) EXCLUSIVE_LOCKS_REQUIRED(!cs);
    bool ProcessMessageSigShares(const CNode& pfrom, const CSigSharesInv& inv, const std::string& msg_type)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
    bool ProcessMessageBatchedSigShares(const CNode& pfrom, const CBatchedSigShares& batchedSigShares)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    //! How many signing sessions of one quorum type a node keeps for one peer; announcements beyond that are dropped
    [[nodiscard]] static size_t MaxSessionsPerPeer(const Consensus::LLMQParams& params);

    // if ProcessMessageSigShare returns false the node should be banned
    //! `sender` is the masternode the peer has proved to be, null if none: a share of a P-384 quorum is taken from its members only
    bool ProcessMessageSigShare(NodeId fromId, const CSigShare& sigShare, const uint256& sender) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    // CollectPendingSigSharesToVerify returns true if there's more work to do.
    // The returned batch contains at most maxShares actual sig shares, drawn one
    // at a time in randomized round-robin order across peers so that no single
    // peer can dominate a batch. Bounding by shares (not by unique sessions)
    // caps the amount of BLS work that can be in-flight in the worker pool.
    bool CollectPendingSigSharesToVerify(
        size_t maxShares, std::unordered_map<NodeId, std::vector<CSigShare>>& retSigShares,
        std::unordered_map<std::pair<Consensus::LLMQType, uint256>, CQuorumCPtr, StaticSaltedHasher>& retQuorums)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    std::vector<std::shared_ptr<CRecoveredSig>> ProcessPendingSigShares(
        const std::vector<CSigShare>& sigSharesToProcess,
        const std::unordered_map<std::pair<Consensus::LLMQType, uint256>, CQuorumCPtr, StaticSaltedHasher>& quorums)
        EXCLUSIVE_LOCKS_REQUIRED(!cs, !cs_pendingSigns);

private:
    [[nodiscard]] std::shared_ptr<CRecoveredSig> ProcessSigShare(const CSigShare& sigShare, const CQuorumCPtr& quorum)
        EXCLUSIVE_LOCKS_REQUIRED(!cs, !cs_pendingSigns);
    [[nodiscard]] std::shared_ptr<CRecoveredSig> TryRecoverSig(const CQuorum& quorum, const uint256& id,
                                                               const uint256& msgHash) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    bool GetSessionInfoByRecvId(NodeId nodeId, uint32_t sessionId, CSigSharesNodeState::SessionInfo& retInfo)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
    /**
     * Whether what a peer sends in this session is for the commitment the chain has for the
     * quorum. It is not when the peer announced the session for another commitment of the quorum
     * hash (its chain has it, or this node's had): that is then dropped, and nobody is to blame.
     * Refreshes the quorum of the session, which may be that of a chain this node has left.
     */
    bool IsOfOurCommitment(NodeId from, uint32_t recv_session_id, CSigSharesNodeState::SessionInfo& session_info)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
    static CSigShare RebuildSigShare(const CSigSharesNodeState::SessionInfo& session, const std::pair<uint16_t, CBLSLazySignature>& in);
    static CSigShare RebuildSigShare(const CSigSharesNodeState::SessionInfo& session, const std::pair<uint16_t, tvrf::LazyPartialEval>& in);
    std::shared_ptr<CRecoveredSig> TryRecoverP384Sig(const CQuorum& quorum, const uint256& id, const uint256& msgHash)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
    std::optional<CSigShare> CreateP384SigShare(const CQuorum& quorum, const uint256& id, const uint256& msgHash) const;
    bool TryAddPendingIncomingSigShare(NodeId nodeId, CSigSharesNodeState& nodeState, const CSigShare& sigShare)
        EXCLUSIVE_LOCKS_REQUIRED(cs);

    void RemoveSigSharesForSession(const uint256& signHash) EXCLUSIVE_LOCKS_REQUIRED(cs);
    //! Whether the share is held already. A P-384 share of another commitment of its quorum
    //! than the held one is not the held one.
    bool IsStored(const CSigShare& sigShare) EXCLUSIVE_LOCKS_REQUIRED(cs);
    /**
     * The shares held for a request of a P-384 quorum are those of one commitment. If they are
     * of another one than `quorum` has (a reorganisation mined another commitment for the quorum
     * hash), they are dropped, the sessions with the peers start over under this commitment, with
     * every share asked for again.
     * @param[out] sign_again the request, if this node had signed it and is to sign it again
     * @return whether shares were dropped
     */
    bool DropSharesOfOtherCommitment(const uint256& signHash, const CQuorumCPtr& quorum,
                                     std::optional<std::pair<uint256, uint256>>& sign_again) EXCLUSIVE_LOCKS_REQUIRED(cs);

public:
    void RemoveNodesIf(std::function<bool(NodeId)> predicate) EXCLUSIVE_LOCKS_REQUIRED(!cs);
    void MarkAsBanned(NodeId nodeId) EXCLUSIVE_LOCKS_REQUIRED(!cs);

private:
    void CollectSigSharesToRequest(std::unordered_map<NodeId, Uint256HashMap<CSigSharesInv>>& sigSharesToRequest)
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    void CollectSigSharesToSend(std::unordered_map<NodeId, Uint256HashMap<CBatchedSigShares>>& sigSharesToSend)
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    void CollectSigSharesToSendConcentrated(std::unordered_map<NodeId, std::vector<CSigShare>>& sigSharesToSend, const std::vector<CNode*>& vNodes) EXCLUSIVE_LOCKS_REQUIRED(cs);
    void CollectSigSharesToAnnounce(std::unordered_map<NodeId, Uint256HashMap<CSigSharesInv>>& sigSharesToAnnounce)
        EXCLUSIVE_LOCKS_REQUIRED(cs);

public:
    void Cleanup() EXCLUSIVE_LOCKS_REQUIRED(!cs);
    bool SendMessages() EXCLUSIVE_LOCKS_REQUIRED(!cs);

    // Dispatcher functions
    std::vector<PendingSignatureData> DispatchPendingSigns() EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingSigns);
    // Worker pool task functions
    [[nodiscard]] std::shared_ptr<CRecoveredSig> SignAndProcessSingleShare(PendingSignatureData work)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingSigns, !cs);
};
} // namespace llmq

#endif // BITCOIN_LLMQ_SIGNING_SHARES_H

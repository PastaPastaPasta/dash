// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INSTANTSEND_INSTANTSEND_H
#define BITCOIN_INSTANTSEND_INSTANTSEND_H

#include <instantsend/db.h>
#include <instantsend/lock.h>
#include <llmq/p384_stage.h>

#include <net_types.h>
#include <protocol.h>
#include <saltedhasher.h>
#include <sync.h>
#include <threadsafety.h>
#include <unordered_lru_cache.h>

#include <atomic>
#include <optional>
#include <utility>
#include <vector>

class CBlockIndex;
class DataStream;
class CSporkManager;
namespace Consensus {
struct LLMQParams;
} // namespace Consensus
namespace util {
struct DbWrapperParams;
} // namespace util
typedef std::shared_ptr<const CTransaction> CTransactionRef;

namespace instantsend {

struct PendingISLockFromPeer {
    NodeId node_id{0};
    InstantSendLockPtr islock;
    //! Verified and announced while it waited for its transaction, so peers may still request it
    bool verified{false};
    //! The other peers that delivered this lock while it waited. What one peer sent next to it
    //! decides how much that peer gets verified, not whether this lock is.
    std::vector<NodeId> also_from{};
};

struct PendingISLockEntry : PendingISLockFromPeer {
    uint256 islock_hash;
};

struct PendingState {
    bool m_pending_work{false};
    std::vector<PendingISLockEntry> m_pending_is;
};
} // namespace instantsend

namespace llmq {

class CInstantSendManager
{
private:
    instantsend::CInstantSendDb db;
    CSporkManager& spork_manager;

    // Hard ceiling on the number of peer-supplied InstantSend locks retained in each of
    // the pending queues -- pendingInstantSendLocks (received, not yet BLS-verified) and
    // pendingNoTxInstantSendLocks (verified, awaiting the locked transaction). The work
    // thread drains continuously, so normal operation keeps only a handful pending; this
    // never triggers legitimately, but it bounds memory if a peer floods locks faster than
    // they can be processed.
    static constexpr size_t MAX_PENDING_INSTANTSEND_LOCKS{1024};

    mutable Mutex cs_pendingLocks;
    // Incoming and not verified yet
    Uint256HashMap<instantsend::PendingISLockFromPeer> pendingInstantSendLocks GUARDED_BY(cs_pendingLocks);
    // Tried to verify but there is no tx yet
    Uint256HashMap<instantsend::PendingISLockFromPeer> pendingNoTxInstantSendLocks GUARDED_BY(cs_pendingLocks);
    //! Verified locks of a P-384 quorum alone, received before this node takes such a lock
    //! (llmq::BLSLocks): kept until it does, see HoldForCut
    Uint256HashMap<instantsend::PendingISLockFromPeer> m_held_for_cut GUARDED_BY(cs_pendingLocks);
    // Regtest-only: when false, FetchPendingLocks() hands out nothing so tests can queue a deterministic batch
    bool m_fetch_pending_active GUARDED_BY(cs_pendingLocks){true};

    // TXs which are neither IS locked nor ChainLocked. We use this to determine for which TXs we need to retry IS
    // locking of child TXs
    struct NonLockedTxInfo {
        const CBlockIndex* pindexMined{nullptr};
        CTransactionRef tx;
        Uint256HashSet children;
    };

    mutable Mutex cs_nonLocked;
    Uint256HashMap<NonLockedTxInfo> nonLockedTxs GUARDED_BY(cs_nonLocked);
    std::unordered_map<COutPoint, uint256, SaltedOutpointHasher> nonLockedTxsByOutpoints GUARDED_BY(cs_nonLocked);

    mutable Mutex cs_pendingRetry;
    Uint256HashSet pendingRetryTxs GUARDED_BY(cs_pendingRetry);

    mutable Mutex cs_timingsTxSeen;
    Uint256HashMap<SteadyClock::time_point> timingsTxSeen GUARDED_BY(cs_timingsTxSeen);

    //! Whether this node still takes the locks of BLS quorums, see llmq::BLSLocks. Written under cs_main.
    std::atomic<llmq::BLSLocks> m_bls_locks{llmq::BLSLocks::BINDING};
    //! Transactions whose BLS lock was taken late, see MarkLateBLSLock. Stored with the locks.
    mutable Mutex cs_late;
    mutable Uint256HashSet m_late_bls_locks GUARDED_BY(cs_late);
    static constexpr size_t MAX_LATE_BLS_LOCKS{10000};
    //! The cut (llmq::BLSLocks): the block E - 1 with which this node passed it (stored with
    //! the locks), and the block E - 1 this node last saw connected, with the time it saw it
    mutable Mutex cs_cut;
    uint256 m_cut_block GUARDED_BY(cs_cut);
    uint256 m_last_bls_block GUARDED_BY(cs_cut);
    std::chrono::seconds m_last_bls_block_seen GUARDED_BY(cs_cut){0};

    mutable Mutex cs_height_cache;
    static constexpr size_t MAX_BLOCK_HEIGHT_CACHE{16384};
    mutable unordered_lru_cache<uint256, int, StaticSaltedHasher, MAX_BLOCK_HEIGHT_CACHE> m_cached_block_heights
        GUARDED_BY(cs_height_cache);
    mutable int m_cached_tip_height GUARDED_BY(cs_height_cache){-1};

public:
    CInstantSendManager() = delete;
    CInstantSendManager(const CInstantSendManager&) = delete;
    CInstantSendManager& operator=(const CInstantSendManager&) = delete;
    explicit CInstantSendManager(CSporkManager& sporkman, const util::DbWrapperParams& db_params);
    ~CInstantSendManager();

    void AddNonLockedTx(const CTransactionRef& tx, const CBlockIndex* pindexMined)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingLocks, !cs_timingsTxSeen);
    void RemoveNonLockedTx(const uint256& txid, bool retryChildren, bool keepMined = false)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingRetry, !cs_timingsTxSeen);
    /** Queue every tracked unmined asset unlock for another locking attempt. Whether an unlock
     *  may be locked depends on the tip (its height window and the credit pool limit), so this
     *  runs on each connected block. */
    void RetryUnminedAssetUnlocks() EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingRetry);

    instantsend::InstantSendLockPtr AttachISLockToTx(const CTransactionRef& tx) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);

    std::unordered_map<const CBlockIndex*, Uint256HashMap<CTransactionRef>> RetrieveISConflicts(
        const uint256& islockHash, const instantsend::InstantSendLock& islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingLocks);
    bool HasTxForLock(const uint256& islockHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);

    void SetBLSLocks(llmq::BLSLocks mode) { m_bls_locks = mode; }
    [[nodiscard]] llmq::BLSLocks GetBLSLocks() const { return m_bls_locks; }
    //! Whether this node passed its cut with this block E - 1 in its chain (llmq::BLSLocksView)
    [[nodiscard]] bool HasCutAt(const uint256& last_bls_block) const EXCLUSIVE_LOCKS_REQUIRED(!cs_cut);
    //! The node passes its cut. It stays past it, also across a restart, while this block is in its chain.
    void RecordCut(const uint256& last_bls_block) EXCLUSIVE_LOCKS_REQUIRED(!cs_cut);
    //! Whether llmq::BLS_LOCKS_CUT_DELAY has passed since this node first saw this block E - 1
    //! in its chain. The first call for a block is where it is seen, and that is stored: a node
    //! that restarts goes on with the minute it had begun. With `past_depth` (the node starts
    //! with its chain past the depth of the cut, and never saw this block arrive) there is
    //! nothing to wait for (llmq::BLSLocksView::waited).
    [[nodiscard]] bool WaitedSince(const uint256& last_bls_block, bool past_depth) EXCLUSIVE_LOCKS_REQUIRED(!cs_cut);

    //! Whether the transaction holds a lock that is shown to whoever asks. (A lock binds from
    //! when it is taken until its transaction is under a ChainLock, whichever quorum made it,
    //! shown or not: see MarkLateBLSLock.)
    bool IsLocked(const uint256& txHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs_late);
    /**
     * The BLS lock of this transaction was taken with the tip at the last block before the
     * exclusive stage or above. The BLS quorums start no signing by then (a session that was
     * open can still end), so a lock that arrives now was finished late or held back, and a
     * node that has passed its cut does not take it. It binds like any lock, and the
     * transaction is shown as locked only once it holds the lock of the P-384 quorum: nobody
     * acts on a lock that part of the network may refuse. The mark is stored with the lock and
     * goes when the lock of the P-384 quorum is written. Returns false if no more can be marked.
     */
    [[nodiscard]] bool MarkLateBLSLock(const uint256& txid) EXCLUSIVE_LOCKS_REQUIRED(!cs_late);
    [[nodiscard]] bool IsLateBLSLock(const uint256& txid) const EXCLUSIVE_LOCKS_REQUIRED(!cs_late);
    void ForgetLateBLSLocks() EXCLUSIVE_LOCKS_REQUIRED(!cs_late);
    //! No height is named any more: what was kept for a cut is dropped
    void ForgetHeldForCut() EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    //! Whether the transaction holds the lock of a P-384 quorum
    bool HasP384Lock(const uint256& txHash) const;
    instantsend::InstantSendLockPtr GetInstantSendLockByInput(const COutPoint& outpoint) const { return db.GetInstantSendLockByInput(outpoint); }
    bool IsWaitingForTx(const uint256& txHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    instantsend::InstantSendLockPtr GetConflictingLock(const CTransaction& tx) const;
    std::optional<std::pair</*islock_hash=*/uint256, /*txid=*/uint256>> ConflictingISLockIfAny(const CTransaction& tx) const;
    /**
     * One of these peers' certificates failed: what else they delivered is not verified on
     * their account. A lock that another peer delivered as well stays; one that nobody else
     * delivered is dropped unverified, and is then a lock this node does not have.
     */
    void DropPendingP384LocksFrom(const std::set<NodeId>& peers) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    //! The transactions that hold the lock of a BLS quorum and none of a P-384 quorum
    [[nodiscard]] std::vector<uint256> GetBLSLockedTxids() const { return db.GetBLSLockedTxids(); }
    void RemoveConflictingISLocksByTx(const CTransaction& tx) EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);

    /* Helpers for communications between CInstantSendManager & NetInstantSend */
    // This helper returns up to 32 pending locks and remove them from queue of pending
    [[nodiscard]] instantsend::PendingState FetchPendingLocks() EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    void EnqueueInstantSendLock(NodeId from, const uint256& hash, std::shared_ptr<instantsend::InstantSendLock> islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    void SetFetchPendingActive(bool active) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    [[nodiscard]] std::vector<CTransactionRef> PrepareTxToRetry()
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingRetry);

    void RemoveBlockISLocks(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex);
    void WriteBlockISLocks(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex);
    void WriteNewISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock,
                        std::optional<int> minedHeight) EXCLUSIVE_LOCKS_REQUIRED(!cs_late, !cs_pendingLocks);
    void AddPendingISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    //! Whether a verified P-384 lock of this transaction is waiting for the transaction to arrive
    bool HasWaitingP384Lock(const uint256& txid) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    /**
     * A verified lock of a P-384 quorum alone, at a node that still takes the locks of BLS
     * quorums: it is not installed, since until the cut a lock of the P-384 quorum binds only
     * together with the BLS quorum's signature, and it is not lost either. One is kept per
     * transaction.
     */
    enum class Held {
        KEPT,
        HAS_ONE,
        NO_ROOM
    };
    Held HoldForCut(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    //! The transactions for which a lock is kept for the cut
    [[nodiscard]] std::vector<uint256> GetHeldForCutTxids() const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    //! A lock of the P-384 quorum is installed for these transactions, or they are under a
    //! ChainLock: what was kept for the cut for them is not needed
    void DropHeldForCut(const std::vector<uint256>& txids) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    //! Whether this node holds or held a lock of a P-384 quorum for the transaction: one that
    //! is installed, or one that was removed with a ChainLock and is still remembered
    bool KnowsP384LockOf(const uint256& txid) const;
    //! Whether a lock of a P-384 quorum from this peer for this transaction waits to be verified
    bool HasPendingP384LockFrom(const uint256& txid, NodeId from) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    //! Whether such a lock is kept for the transaction
    bool IsHeldForCut(const uint256& txid) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    //! The cut has come: those locks go to the queue of the locks that are processed
    size_t ReleaseHeldForCut() EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    //! The cut has come: a lock of a BLS quorum that was not verified by now is not taken
    size_t DropUnverifiedBLSLocks() EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    //! The transactions that are tracked without a lock
    [[nodiscard]] std::vector<CTransactionRef> GetNonLockedTxs() const EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked);

    bool PreVerifyIsLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from) const;

    bool AlreadyHave(const CInv& inv) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    bool GetInstantSendLockByHash(const uint256& hash, instantsend::InstantSendLock& ret) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    instantsend::InstantSendLockPtr GetInstantSendLockByTxid(const uint256& txid) const;

    void TransactionIsRemoved(const CTransactionRef& tx)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache, !cs_nonLocked, !cs_pendingRetry, !cs_timingsTxSeen);
    void RemoveConflictingLock(const uint256& islockHash, const instantsend::InstantSendLock& islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);
    void TryEmplacePendingLock(const uint256& hash, const NodeId id, const instantsend::InstantSendLockPtr& islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);

    size_t GetInstantSendLockCount() const;

    struct Counts {
        size_t m_verified{0};
        size_t m_unverified{0};
        size_t m_awaiting_tx{0};
        size_t m_unprotected_tx{0};
    };
    Counts GetCounts() const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks, !cs_nonLocked);

    void CacheBlockHeight(const CBlockIndex* const block_index) const EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);
    void CacheDisconnectBlock(const CBlockIndex* pindexDisconnected) EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);
    std::optional<int> GetCachedHeight(const uint256& hash) const EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);
    void CacheTipHeight(const CBlockIndex* const tip) const EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);
    int GetTipHeight() const EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);

    bool IsInstantSendEnabled() const;
    Uint256HashMap<instantsend::InstantSendLockPtr> RemoveConfirmedInstantSendLocks(const CBlockIndex* pindex)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingRetry, !cs_timingsTxSeen, !cs_pendingLocks);
};
} // namespace llmq

#endif // BITCOIN_INSTANTSEND_INSTANTSEND_H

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

    //! What BLS locks are worth by the tip of the active chain. Written under cs_main with the tip.
    std::atomic<llmq::BLSLocks> m_bls_locks{llmq::BLSLocks::BINDING};
    //! Blocks that were refused for a BLS lock, to be looked at again once such locks bind nothing
    mutable Mutex cs_refused;
    std::vector<uint256> m_refused_for_bls_lock GUARDED_BY(cs_refused);
    //! Whether m_refused_for_bls_lock holds what the database has
    bool m_refused_loaded GUARDED_BY(cs_refused){false};
    //! Transactions whose BLS lock SetBLSLocks removed, and which are without a lock since
    std::vector<uint256> m_unlocked_at_handover GUARDED_BY(cs_refused);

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

    /**
     * With the tip. Where the next block becomes one of the exclusive stage, the BLS locks that
     * were taken while that stage was named are removed with it: a node that was past this
     * block when one of them was made never took it, and what a node holds must not differ
     * between nodes for good. (The ones that were taken before are kept: every node has them.)
     */
    void SetBLSLocks(llmq::BLSLocks mode) EXCLUSIVE_LOCKS_REQUIRED(!cs_refused, !cs_pendingLocks);
    //! The transactions that lost their lock that way since this was last asked
    [[nodiscard]] std::vector<uint256> TakeUnlockedAtHandover() EXCLUSIVE_LOCKS_REQUIRED(!cs_refused);
    [[nodiscard]] llmq::BLSLocks GetBLSLocks() const { return m_bls_locks; }

    //! Whether the transaction holds a lock that binds at the tip: the next block and the mempool are held to it
    bool IsLocked(const uint256& txHash) const;
    /**
     * Whether the transaction holds a lock that somebody can act on: one that binds now and
     * will go on binding. Between the block that names the start of the exclusive stage of the
     * P-384 deployment and that start, that is the lock of the P-384 quorum only.
     */
    bool IsLockFinal(const uint256& txHash) const;
    //! Whether the transaction holds the lock of a P-384 quorum
    bool HasP384Lock(const uint256& txHash) const;
    bool IsWaitingForTx(const uint256& txHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    /**
     * A lock on another transaction that spends an input of `tx`. `bls_binds` says whether the
     * lock of a BLS quorum counts: by the tip if it is not given, and by the block's own place in
     * its chain where a block is validated. (A block is connected on the tip, so the two agree
     * there. The BLS locks that were taken while the start of the exclusive stage was named are
     * gone from the database when a block of that stage is next: CInstantSendDb::IsHandoverLock.)
     */
    instantsend::InstantSendLockPtr GetConflictingLock(const CTransaction& tx, std::optional<bool> bls_binds = std::nullopt) const;
    struct Conflict {
        uint256 islock_hash;
        uint256 txid;
        bool p384;
        //! the lock of a BLS quorum that goes with the last block before the exclusive stage
        bool handover;
    };
    std::optional<Conflict> ConflictingISLockIfAny(const CTransaction& tx, std::optional<bool> bls_binds = std::nullopt) const;
    //! A block was refused for a BLS lock only that goes with the last block before the
    //! exclusive stage. Kept, also across a restart, until ForgetRefusedForBLSLock.
    void NoteRefusedForBLSLock(const uint256& block_hash) EXCLUSIVE_LOCKS_REQUIRED(!cs_refused);
    [[nodiscard]] std::vector<uint256> GetRefusedForBLSLock() EXCLUSIVE_LOCKS_REQUIRED(!cs_refused);
    void ForgetRefusedForBLSLock(const std::vector<uint256>& block_hashes) EXCLUSIVE_LOCKS_REQUIRED(!cs_refused);
    //! The unverified P-384 locks that wait from these peers are not verified: one of theirs failed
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
    void WriteNewISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, std::optional<int> minedHeight);
    void AddPendingISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    //! Whether a verified P-384 lock of this transaction is waiting for the transaction to arrive
    bool HasWaitingP384Lock(const uint256& txid) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    /**
     * Removes every lock of a BLS quorum, installed or waiting, and returns how many. For when
     * a ChainLock holds a block that the exclusive stage of the P-384 deployment follows: no
     * chain on which such a lock binds can become the active one any more. Until then they are
     * kept without effect (BLSLocks::RETIRED), for a reorganisation to below that block.
     */
    size_t RetireBLSLocks() EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);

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
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingRetry, !cs_timingsTxSeen);
};
} // namespace llmq

#endif // BITCOIN_INSTANTSEND_INSTANTSEND_H

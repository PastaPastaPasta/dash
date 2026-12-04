// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INSTANTSEND_NET_INSTANTSEND_H
#define BITCOIN_INSTANTSEND_NET_INSTANTSEND_H

#include <kernel/cs_main.h>
#include <llmq/p384_stage.h>
#include <net_processing.h>
#include <saltedhasher.h>
#include <util/threadinterrupt.h>
#include <util/time.h>
#include <validationinterface.h>

#include <atomic>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <thread>
#include <tuple>
#include <vector>

class CChain;
class ChainstateManager;

namespace Consensus {
struct LLMQParams;
} // namespace Consensus

namespace chainlock {
class Chainlocks;
} // namespace chainlock

class CMasternodeSync;
class CTxMemPool;

namespace instantsend {
struct InstantSendLock;
using InstantSendLockPtr = std::shared_ptr<InstantSendLock>;
struct PendingISLockEntry;
class InstantSendSigner;
} // namespace instantsend
namespace llmq {
class CSigningManager;
class CInstantSendManager;
class CQuorumManager;
} // namespace llmq

class NetInstantSend final : public NetHandler, public CValidationInterface
{
public:
    NetInstantSend(PeerManagerInternal* peer_manager, llmq::CInstantSendManager& is_manager,
                   instantsend::InstantSendSigner* signer, llmq::CSigningManager& sigman, llmq::CQuorumManager& qman,
                   const chainlock::Chainlocks& chainlocks, const ChainstateManager& chainman, CTxMemPool& mempool,
                   const CMasternodeSync& mn_sync) :
        NetHandler(peer_manager),
        m_is_manager{is_manager},
        m_signer{signer},
        m_sigman{sigman},
        m_qman(qman),
        m_chainlocks{chainlocks},
        m_chainman{chainman},
        m_mempool{mempool},
        m_mn_sync{mn_sync}
    {
        workInterrupt.reset();
    }
    void ProcessMessage(CNode& pfrom, const std::string& msg_type, DataStream& vRecv) override;

    void Start() override EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);
    void Stop() override;
    void Interrupt() override { workInterrupt(); };

    void WorkThreadMain() EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);

protected:
    // -- CValidationInterface
    void SynchronousUpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork,
                                    bool fInitialDownload) override;
    void UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload) override;
    void TransactionAddedToMempool(const CTransactionRef&, int64_t, uint64_t mempool_sequence) override;
    void TransactionRemovedFromMempool(const CTransactionRef& ptx, MemPoolRemovalReason reason,
                                       uint64_t mempool_sequence) override;
    void BlockConnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);
    void BlockDisconnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindexDisconnected) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);
    void NotifyChainLock(const CBlockIndex* pindex, const std::shared_ptr<const chainlock::ChainLockSig>& clsig) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);

private:
    struct BatchVerificationData;
    //! What a transaction in the queue is, in the order in which the kinds are signed for
    enum class RelockGroup : uint8_t {
        //! Its BLS lock was taken with the tip at the last block before the exclusive stage or
        //! above: the only transactions about which honest nodes can disagree
        LATE,
        //! It held a BLS lock at the block that names the switch
        BEFORE_NAMING,
        //! Its BLS lock was taken during the handover
        ARRIVED,
        //! It was without a lock at this member's cut: sent while nothing new was locked
        UNLOCKED_AT_CUT,
    };

    bool ValidateIncomingISLock(const instantsend::InstantSendLock& islock, NodeId node_id);
    std::optional<int> ResolveCycleHeight(const uint256& cycle_hash);
    bool ValidateDeterministicCycleHeight(int cycle_height, const Consensus::LLMQParams& llmq_params, NodeId node_id);

    std::unique_ptr<BatchVerificationData> BuildVerificationBatch(const Consensus::LLMQParams& llmq_params,
                                                                  int signOffset, bool ban,
                                                                  const std::vector<instantsend::PendingISLockEntry>& pend);
    Uint256HashMap<NodeId> ApplyVerificationResults(
        const Consensus::LLMQParams& llmq_params, bool ban,
        BatchVerificationData& data,
        const std::vector<instantsend::PendingISLockEntry>& pend) EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);

    void ProcessPendingISLocks(std::vector<instantsend::PendingISLockEntry>&& locks_to_process) EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);
    void ProcessPendingISLocksOfType(Consensus::LLMQType llmqType, std::vector<instantsend::PendingISLockEntry>&& locks_to_process)
        EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);
    /**
     * @param bls_part_checked The signature of the BLS quorum that the lock carries was verified
     * @param taken_before The lock was verified before and waited for its transaction
     * @return false if the lock is one this node should still ask its peers for: it verified
     *         and could not be kept
     */
    bool ProcessInstantSendLock(NodeId from, const uint256& hash, const instantsend::InstantSendLockPtr& islock,
                                bool bls_part_checked, bool taken_before) EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);
    //! Whether the transaction is in a block of the active chain that a ChainLock holds: one this
    //! node has, or one that the coinbase of its tip proves. Needs the transaction index for a
    //! transaction that is not in the mempool.
    bool IsUnderChainLock(const uint256& txid);
    //! The block from which the quorum of a BLS lock is selected: SelectQuorumForSigningStartBlock,
    //! and for a tip in the exclusive stage the last block before it
    const CBlockIndex* BLSLockStartBlock(const CChain& active_chain, int sign_height, int sign_offset) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    enum class BLSPart { GOOD, BAD, UNKNOWN };
    //! The signature of the BLS quorum in a lock that carries one next to the certificate
    BLSPart CheckBLSPart(const instantsend::InstantSendLock& islock);
    void RemoveMempoolConflictsForLock(const uint256& hash, const instantsend::InstantSendLock& islock);

    Uint256HashMap<NodeId> ProcessPendingInstantSendLocks(
        const Consensus::LLMQParams& llmq_params, int signOffset, bool ban,
        const std::vector<instantsend::PendingISLockEntry>& pend) EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);
    //! The BLS lock of another transaction on an input of a lock of the P-384 quorum goes, after the cut
    void RemoveOverriddenBLSLocks(const uint256& hash, const instantsend::InstantSendLock& islock);

    void ResolveBlockConflicts(const uint256& islockHash, const instantsend::InstantSendLock& islock);

    void TruncateRecoveredSigsForInputs(const instantsend::InstantSendLock& islock);

    void HandleFullyConfirmedBlock(const CBlockIndex* pindex);
    //! Whether this node takes a lock of this scheme at its tip
    bool TakesLock(const instantsend::InstantSendLock& islock) const;
    //! Whether this node still takes the locks of BLS quorums (llmq::BLSLocks), from the tip,
    //! the ChainLocks it knows of and what it knows of its own cut. Where it finds the node
    //! past its cut for the first time, that is recorded.
    llmq::BLSLocks UpdateBLSLocks(bool at_start = false) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! The greatest height of a ChainLock that the coinbase of the tip proves: a block is
    //! valid only if what its coinbase says of the best ChainLocks is. -1 if none.
    int ChainLockHeightProvenByTip(const CBlockIndex& tip) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! (one read of the tip's block per tip)
    std::pair<uint256, int> m_proven_by_tip GUARDED_BY(::cs_main){uint256{}, -1};
    //! Looks whether that has changed, and does what follows a change: see the definition
    void BLSLocksChanged(bool at_start = false) EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);
    //! A transaction is to get the lock of the P-384 quorum. Only a masternode signs.
    void QueueRelock(const CTransaction& tx, RelockGroup group) EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);
    /**
     * Sign for queued transactions, a bounded number of signing sessions at a time: every
     * member starts the same sessions with every other, and a peer drops what goes beyond its
     * limit per sender. A transaction whose lock has not come is signed for again.
     */
    void AdvanceRelocks() EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);
    void ClearConflicting(const Uint256HashMap<CTransactionRef>& to_delete);

    llmq::CInstantSendManager& m_is_manager;
    instantsend::InstantSendSigner* m_signer; // non-null only for masternode
    llmq::CSigningManager& m_sigman;
    llmq::CQuorumManager& m_qman;
    const chainlock::Chainlocks& m_chainlocks;
    const ChainstateManager& m_chainman;
    CTxMemPool& m_mempool;
    const CMasternodeSync& m_mn_sync;

    /**
     * The place of a transaction in the queue. The ones whose BLS lock was taken late come
     * before everything else. Then, every member computing it alike and nobody choosing it: the
     * transactions that were locked before the block that names the switch, in the order of the
     * hash of that block's hash and their id; the ones locked since, in the order in which
     * their locks arrived; and the ones that were without a lock at the cut, by that hash
     * again. A transaction beyond the first few that spend the outputs of one transaction
     * waits behind everything else that is not late.
     */
    using RelockKey =
        std::tuple</*behind=*/bool, /*tier=*/size_t, /*group=*/RelockGroup, /*sequence=*/uint64_t, /*rank=*/uint256>;
    struct Relock {
        SteadyClock::time_point started;
        size_t sessions{0};
        int attempts{0};
        //! When the lock was seen: the sessions go on counting for a while at the peers
        std::optional<SteadyClock::time_point> locked;
        RelockKey key;
        uint256 parent;
    };
    struct QueuedRelock {
        RelockKey key;
        uint256 parent;
        int attempts{0};
    };
    mutable Mutex m_relock_mutex;
    //! Transactions waiting to be signed for, in the order in which they are taken
    std::map<RelockKey, uint256> m_relock_queue GUARDED_BY(m_relock_mutex);
    Uint256HashMap<QueuedRelock> m_relock_queued GUARDED_BY(m_relock_mutex);
    //! How many waiting transactions spend outputs of one transaction
    Uint256HashMap<size_t> m_relock_parents GUARDED_BY(m_relock_mutex);
    uint64_t m_relock_sequence GUARDED_BY(m_relock_mutex){0};
    //! The hash of the block that names the switch, for the order of what was locked before it
    uint256 m_relock_salt GUARDED_BY(m_relock_mutex);
    //! Transactions that are being signed for
    Uint256HashMap<Relock> m_relocking GUARDED_BY(m_relock_mutex);
    void ClearRelocks() EXCLUSIVE_LOCKS_REQUIRED(m_relock_mutex);
    void EnqueueRelock(const uint256& txid, const QueuedRelock& queued) EXCLUSIVE_LOCKS_REQUIRED(m_relock_mutex);
    void DequeueRelock(const uint256& txid) EXCLUSIVE_LOCKS_REQUIRED(m_relock_mutex);
    //! The value of llmq::BLSLocks that was acted on last
    std::atomic<llmq::BLSLocks> m_seen_bls_locks{llmq::BLSLocks::BINDING};

    std::thread workThread;
    CThreadInterrupt workInterrupt;
};

#endif // BITCOIN_INSTANTSEND_NET_INSTANTSEND_H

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
#include <vector>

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

    void WorkThreadMain();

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
    void NotifyChainLock(const CBlockIndex* pindex, const std::shared_ptr<const chainlock::ChainLockSig>& clsig) override;

private:
    struct BatchVerificationData;

    bool ValidateIncomingISLock(const instantsend::InstantSendLock& islock, NodeId node_id);
    std::optional<int> ResolveCycleHeight(const uint256& cycle_hash);
    bool ValidateDeterministicCycleHeight(int cycle_height, const Consensus::LLMQParams& llmq_params, NodeId node_id);

    std::unique_ptr<BatchVerificationData> BuildVerificationBatch(const Consensus::LLMQParams& llmq_params,
                                                                  int signOffset, bool ban,
                                                                  const std::vector<instantsend::PendingISLockEntry>& pend);
    Uint256HashSet ApplyVerificationResults(
        const Consensus::LLMQParams& llmq_params, bool ban,
        BatchVerificationData& data,
        const std::vector<instantsend::PendingISLockEntry>& pend) EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);

    void ProcessPendingISLocks(std::vector<instantsend::PendingISLockEntry>&& locks_to_process) EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);
    void ProcessPendingISLocksOfType(Consensus::LLMQType llmqType, std::vector<instantsend::PendingISLockEntry>&& locks_to_process)
        EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);
    void ProcessInstantSendLock(NodeId from, const uint256& hash, const instantsend::InstantSendLockPtr& islock)
        EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);
    void RemoveMempoolConflictsForLock(const uint256& hash, const instantsend::InstantSendLock& islock);

    Uint256HashSet ProcessPendingInstantSendLocks(
        const Consensus::LLMQParams& llmq_params, int signOffset, bool ban,
        const std::vector<instantsend::PendingISLockEntry>& pend) EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);

    void ResolveBlockConflicts(const uint256& islockHash, const instantsend::InstantSendLock& islock);

    void TruncateRecoveredSigsForInputs(const instantsend::InstantSendLock& islock);

    void HandleFullyConfirmedBlock(const CBlockIndex* pindex);
    //! Whether this node takes a lock of this scheme at its tip
    bool TakesLock(const instantsend::InstantSendLock& islock) const;
    /**
     * What BLS locks are worth changed with the tip (llmq::BLSLocks): see the definition for
     * what follows each change.
     */
    void BLSLocksChanged() EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);
    //! The blocks that were refused for a BLS lock are blocks like any other once those locks
    //! bind nothing: called by the work thread
    void ReconsiderRefusedBlocks();
    std::atomic<bool> m_reconsider_refused{false};
    //! A transaction that holds a BLS lock is to get the lock of the P-384 quorum. Only a masternode signs.
    void QueueRelock(const uint256& txid) EXCLUSIVE_LOCKS_REQUIRED(!m_relock_mutex);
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

    struct Relock {
        SteadyClock::time_point started;
        size_t sessions{0};
        int attempts{0};
        //! When the lock was seen: the sessions go on counting for a while at the peers
        std::optional<SteadyClock::time_point> locked;
    };
    mutable Mutex m_relock_mutex;
    //! Transactions waiting to be signed for, in the order in which every member takes them
    std::set<uint256> m_relock_queue GUARDED_BY(m_relock_mutex);
    //! How often each of them was signed for without a lock
    Uint256HashMap<int> m_relock_attempts GUARDED_BY(m_relock_mutex);
    //! Transactions that are being signed for
    Uint256HashMap<Relock> m_relocking GUARDED_BY(m_relock_mutex);
    //! The value of llmq::BLSLocks that was acted on last
    std::atomic<llmq::BLSLocks> m_seen_bls_locks{llmq::BLSLocks::BINDING};

    std::thread workThread;
    CThreadInterrupt workInterrupt;
};

#endif // BITCOIN_INSTANTSEND_NET_INSTANTSEND_H

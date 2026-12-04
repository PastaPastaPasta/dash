// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CHAINLOCK_HANDLER_H
#define BITCOIN_CHAINLOCK_HANDLER_H

#include <limitedmap.h>
#include <net_types.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <saltedhasher.h>
#include <sync.h>
#include <util/time.h>
#include <validationinterface.h>

#include <gsl/pointers.h>

#include <atomic>
#include <cassert>
#include <chrono>
#include <map>
#include <memory>
#include <thread>

class CBlock;
class CBlockIndex;
class CMasternodeSync;
class ChainstateManager;
class CScheduler;
class CTxMemPool;
struct MessageProcessingResult;

namespace llmq {
class CQuorumManager;
enum class VerifyRecSigStatus : uint8_t;
} // namespace llmq

namespace chainlock {
class Chainlocks;
struct ChainLockSig;

class ChainlockHandler final : public CValidationInterface
{
private:
    chainlock::Chainlocks& m_chainlocks;

    ChainstateManager& m_chainman;
    CTxMemPool& mempool;
    const CMasternodeSync& m_mn_sync;
    std::unique_ptr<CScheduler> scheduler;
    std::unique_ptr<std::thread> scheduler_thread;

    mutable Mutex cs;
    std::atomic<bool> tryLockChainTipScheduled{false};
    std::atomic<bool> isEnabled{false};

    static constexpr size_t SEEN_CHAINLOCKS_CUTOFF_SIZE{1024};
    static constexpr size_t SEEN_CHAINLOCKS_MAX_SIZE{2 * SEEN_CHAINLOCKS_CUTOFF_SIZE};

    const CBlockIndex* lastNotifyChainLockBlockIndex GUARDED_BY(cs){nullptr};
    Uint256HashMap<std::chrono::seconds> txFirstSeenTime GUARDED_BY(cs);

    unordered_limitedmap<uint256, std::chrono::seconds, StaticSaltedHasher> seenChainLocks GUARDED_BY(cs);
    //! When a peer last sent a ChainLock that this node could not judge (see SelectVerificationStart)
    std::map<NodeId, std::chrono::seconds> m_unjudged_from GUARDED_BY(cs);

    CleanupThrottler<NodeClock> cleanupThrottler;

public:
    ChainlockHandler() = delete;
    ChainlockHandler(const ChainlockHandler&) = delete;
    ChainlockHandler& operator=(const ChainlockHandler&) = delete;
    explicit ChainlockHandler(chainlock::Chainlocks& chainlocks, ChainstateManager& chainman, CTxMemPool& _mempool,
                              const CMasternodeSync& mn_sync);
    ~ChainlockHandler();

    void Start();
    void Stop();

    bool AlreadyHave(const CInv& inv) const EXCLUSIVE_LOCKS_REQUIRED(!cs);
    void UpdateTxFirstSeenMap(const Uint256HashSet& tx, const int64_t& time) EXCLUSIVE_LOCKS_REQUIRED(!cs);
    size_t SeenChainLockCacheSizeForTesting() const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    [[nodiscard]] MessageProcessingResult ProcessCoinbaseChainLock(const CBlock& block, const CBlockIndex* pindex,
                                                                   const llmq::CQuorumManager& qman)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    //! The same for the P-384 ChainLock a version 5 coinbase carries
    [[nodiscard]] MessageProcessingResult ProcessCoinbaseP384ChainLock(const CBlock& block, const CBlockIndex* pindex,
                                                                       const llmq::CQuorumManager& qman)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    [[nodiscard]] MessageProcessingResult ProcessNewChainLock(NodeId from, const chainlock::ChainLockSig& clsig,
                                                              const llmq::CQuorumManager& qman,

                                                              const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    /**
     * The block from which the quorum that verifies `clsig` is selected, and whether this node
     * can tell a bad ChainLock from one of a chain it does not know. Where the P-384 deployment
     * can activate, the block is on the chain of the block the ChainLock signs, if this node has
     * it: two chains can be in different stages, and so have different quorums in use. The
     * commitments this node knows are those of its active chain, so it can judge only where
     * that block is on the active chain.
     */
    struct VerificationStart {
        const CBlockIndex* signed_block{nullptr};
        const CBlockIndex* start{nullptr};
        bool authoritative{true};
    };
    VerificationStart SelectVerificationStart(const chainlock::ChainLockSig& clsig) const;
    //! Verifies `clsig` from that block. NoQuorum also where this node's state cannot answer.
    llmq::VerifyRecSigStatus VerifyFrom(const VerificationStart& start, const chainlock::ChainLockSig& clsig,
                                        const llmq::CQuorumManager& qman) const;

public:
    void CheckActiveState() EXCLUSIVE_LOCKS_REQUIRED(!cs);
    void EnforceBestChainLock() EXCLUSIVE_LOCKS_REQUIRED(!cs);

    bool IsTxSafeForMining(const uint256& txid) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    void CleanupFromSigner(const std::vector<std::shared_ptr<Uint256HashSet>>& cleanup_txes) EXCLUSIVE_LOCKS_REQUIRED(!cs);

protected:
    // CValidationInterface
    void AcceptedBlockHeader(const CBlockIndex* pindexNew) override EXCLUSIVE_LOCKS_REQUIRED(!cs);
    void UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload) override
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
    void TransactionAddedToMempool(const CTransactionRef& tx, int64_t nAcceptTime, uint64_t mempool_sequence) override
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    void BlockConnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex) override
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

private:
    void Cleanup() EXCLUSIVE_LOCKS_REQUIRED(!cs);
    [[nodiscard]] MessageProcessingResult ProcessChainLock(NodeId from, const chainlock::ChainLockSig& clsig,
                                                           const llmq::CQuorumManager& qman, const uint256& hash,
                                                           bool held) EXCLUSIVE_LOCKS_REQUIRED(!cs);
    /**
     * (dormancy) Whether the P-384 deployment has anything to say about this ChainLock: it is
     * active at the tip, or the ChainLock is of the P-384 form, or it signs a known block on a
     * chain for which the deployment is active or cannot be told to be inactive. Where it has
     * not, on a network on which the deployment is only scheduled as on one on which it cannot
     * activate, the ChainLock is processed as it always was.
     */
    [[nodiscard]] bool IsP384InPlay(const chainlock::ChainLockSig& clsig) const;
    //! A ChainLock as it was processed before the P-384 deployment
    //! (`held`: one that was held and is looked at again, see ReprocessHeldChainLocks)
    [[nodiscard]] MessageProcessingResult ProcessChainLockBeforeP384(NodeId from, const chainlock::ChainLockSig& clsig,
                                                                     const llmq::CQuorumManager& qman, const uint256& hash,
                                                                     bool held) EXCLUSIVE_LOCKS_REQUIRED(!cs);
    //! Looks again at the ChainLocks that were held for `block_hash`, or at all that are held.
    void ReprocessHeldChainLocks(const uint256* block_hash) EXCLUSIVE_LOCKS_REQUIRED(!cs);
    //! Whether a ChainLock that this node may not be able to judge is looked at for this peer now.
    bool AllowUnjudgedChainLock(NodeId from) EXCLUSIVE_LOCKS_REQUIRED(!cs);
};
} // namespace chainlock

#endif // BITCOIN_CHAINLOCK_HANDLER_H

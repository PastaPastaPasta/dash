// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainlock/handler.h>

#include <chain.h>
#include <chainlock/chainlock.h>
#include <chainlock/clsig.h>
#include <chainparams.h>
#include <consensus/validation.h>
#include <deploymentstatus.h>
#include <evo/cbtx.h>
#include <evo/specialtx.h>
#include <instantsend/instantsend.h>
#include <llmq/p384_stage.h>
#include <llmq/quorumsman.h>
#include <masternode/sync.h>
#include <msg_result.h>
#include <node/interface_ui.h>
#include <scheduler.h>
#include <stats/client.h>
#include <txmempool.h>
#include <util/std23.h>
#include <util/thread.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>

// Forward declaration to break dependency over node/transaction.h
namespace node {
class BlockManager;
CTransactionRef GetTransaction(const CBlockIndex* const block_index, const CTxMemPool* const mempool,
                               const uint256& hash, uint256& hashBlock, const BlockManager& blockman);
} // namespace node

using node::GetTransaction;

namespace {
static constexpr auto CLEANUP_SEEN_TIMEOUT{24h};
//! How long to wait for islocks until we consider a block with non-islocked TXs to be safe to sign
static constexpr auto WAIT_FOR_ISLOCK_TIMEOUT{10min};
} // anonymous namespace

namespace chainlock {
ChainlockHandler::ChainlockHandler(chainlock::Chainlocks& chainlocks, ChainstateManager& chainman, CTxMemPool& _mempool,
                                   const CMasternodeSync& mn_sync) :
    m_chainlocks{chainlocks},
    m_chainman{chainman},
    mempool{_mempool},
    m_mn_sync{mn_sync},
    scheduler{std::make_unique<CScheduler>()},
    scheduler_thread{
        std::make_unique<std::thread>(std::thread(util::TraceThread, "cl-schdlr", [&] { scheduler->serviceQueue(); }))},
    seenChainLocks{SEEN_CHAINLOCKS_CUTOFF_SIZE, SEEN_CHAINLOCKS_MAX_SIZE}
{
}

ChainlockHandler::~ChainlockHandler()
{
    Stop();
}

void ChainlockHandler::Start()
{
    scheduler->scheduleEvery(
        [&]() {
            CheckActiveState();
            EnforceBestChainLock();
            Cleanup();
        },
        std::chrono::seconds{5});
}

void ChainlockHandler::Stop()
{
    scheduler->stop();
    if (scheduler_thread->joinable()) {
        scheduler_thread->join();
    }
}

bool ChainlockHandler::AlreadyHave(const CInv& inv) const
{
    {
        LOCK(cs);
        if (seenChainLocks.count(inv.hash) != 0) {
            return true;
        }
    }

    chainlock::ChainLockSig clsig;
    return m_chainlocks.GetChainLockByHash(inv.hash, clsig);
}

size_t ChainlockHandler::SeenChainLockCacheSizeForTesting() const
{
    LOCK(cs);
    return seenChainLocks.size();
}

void ChainlockHandler::UpdateTxFirstSeenMap(const Uint256HashSet& tx, const int64_t& time)
{
    AssertLockNotHeld(cs);
    LOCK(cs);
    for (const auto& txid : tx) {
        txFirstSeenTime.emplace(txid, time);
    }
}

MessageProcessingResult ChainlockHandler::ProcessCoinbaseChainLock(const CBlock& block, const CBlockIndex* pindex,
                                                                   const llmq::CQuorumManager& qman)
{
    if (!m_mn_sync.IsBlockchainSynced() || !m_chainlocks.IsEnabled() || pindex == nullptr ||
        !DeploymentActiveAt(*pindex, Params().GetConsensus(), Consensus::DEPLOYMENT_V20) || block.vtx.empty()) {
        return {};
    }

    const auto cbtx = GetTxPayload<CCbTx>(*block.vtx.front(), /*assert_type=*/false);
    if (!cbtx || cbtx->nVersion < CCbTx::Version::CLSIG_AND_BALANCE || !cbtx->bestCLSignature.Get().IsValid()) {
        return {};
    }

    // The offset is relative to the containing block's parent. Check it before converting to a signed height.
    if (pindex->nHeight <= 0 || cbtx->bestCLHeightDiff >= static_cast<uint32_t>(pindex->nHeight)) {
        return {};
    }
    const int32_t height = pindex->nHeight - static_cast<int32_t>(cbtx->bestCLHeightDiff) - 1;
    if (height <= m_chainlocks.GetBestBLSChainlock().getHeight()) {
        return {};
    }
    const auto* ancestor = pindex->GetAncestor(height);
    if (ancestor == nullptr) {
        return {};
    }
    const ChainLockSig clsig{height, ancestor->GetBlockHash(), cbtx->bestCLSignature.Get()};
    return ProcessNewChainLock(/*from=*/-1, clsig, qman, clsig.GetHash());
}

MessageProcessingResult ChainlockHandler::ProcessCoinbaseP384ChainLock(const CBlock& block, const CBlockIndex* pindex,
                                                                       const llmq::CQuorumManager& qman)
{
    if (!m_mn_sync.IsBlockchainSynced() || !m_chainlocks.IsEnabled() || pindex == nullptr || block.vtx.empty()) {
        return {};
    }
    // Only the block that first carries a P-384 ChainLock has its certificate
    const auto cbtx = GetTxPayload<CCbTx>(*block.vtx.front(), /*assert_type=*/false);
    if (!cbtx || cbtx->nVersion < CCbTx::Version::P384_CHAINLOCK || cbtx->p384BestCLCert.IsNull() ||
        pindex->nHeight <= 0 || cbtx->p384BestCLHeightDiff >= static_cast<uint32_t>(pindex->nHeight)) {
        return {};
    }
    const int32_t height = pindex->nHeight - static_cast<int32_t>(cbtx->p384BestCLHeightDiff) - 1;
    if (height <= m_chainlocks.GetBestP384Chainlock().first.getHeight()) {
        return {};
    }
    const auto* ancestor = pindex->GetAncestor(height);
    if (ancestor == nullptr) {
        return {};
    }
    const ChainLockSig clsig{height, ancestor->GetBlockHash(), cbtx->p384BestCLCert};
    return ProcessNewChainLock(/*from=*/-1, clsig, qman, clsig.GetHash());
}

MessageProcessingResult ChainlockHandler::ProcessNewChainLock(const NodeId from, const chainlock::ChainLockSig& clsig,
                                                              const llmq::CQuorumManager& qman, const uint256& hash)
{
    CheckActiveState();

    // Which scheme decides for the block this ChainLock signs. BLS decides until the P-384
    // deployment reaches its exclusive stage; from its shadow stage on, P-384 ChainLocks exist
    // next to the BLS ones without deciding anything. The stage is that of the signed block on
    // its own chain: two chains can start the exclusive stage at different heights. A block
    // this node does not have yet is taken to extend the active chain, and its header, when it
    // comes, must agree (AcceptedBlockHeader).
    const CBlockIndex* pindex{nullptr};
    std::optional<llmq::P384Stage> known_stage;
    {
        LOCK(::cs_main);
        pindex = m_chainman.m_blockman.LookupBlockIndex(clsig.getBlockHash());
        if (pindex != nullptr && pindex->nHeight == clsig.getHeight()) {
            known_stage = llmq::TryGetP384Stage(pindex->pprev, m_chainman);
        } else {
            try {
                known_stage = llmq::GetP384StageAtHeight(clsig.getHeight(), m_chainman.ActiveTip(), m_chainman);
            } catch (const llmq::P384SwitchRecordError&) {
            }
        }
    }
    if (!known_stage) {
        // The chain of the signed block has passed a switch check that this node has not made
        // (it never connected that chain). Nothing is concluded from the ChainLock, and nothing
        // about the peer; it is not remembered, so it is looked at again when it comes again.
        LogPrint(BCLog::CHAINLOCKS, "ChainlockHandler::%s -- CLSIG (%s) for a block on a chain whose stage is not known here, peer=%d\n",
                 __func__, clsig.ToString(), from);
        return {};
    }
    const llmq::P384Stage stage{*known_stage};
    const bool decides{clsig.IsP384() == (stage >= llmq::P384Stage::EXCLUSIVE)};
    if (clsig.IsP384() ? stage < llmq::P384Stage::SHADOW : !decides) {
        LogPrint(BCLog::CHAINLOCKS, "ChainlockHandler::%s -- CLSIG (%s) of a scheme that does not sign at its height, stage=%s peer=%d\n",
                 __func__, clsig.ToString(), std::string{llmq::ToString(stage)}, from);
        return {};
    }
    // A BLS ChainLock is compared with the best BLS one: once a P-384 ChainLock decides, the last
    // BLS one (which the coinbase goes on carrying) can still be learned.
    const int32_t best_height{!clsig.IsP384() ? m_chainlocks.GetBestBLSChainlock().getHeight()
                              : decides       ? m_chainlocks.GetBestChainLockHeight()
                                              : m_chainlocks.GetBestP384Chainlock().first.getHeight()};

    {
        LOCK(cs);
        if (seenChainLocks.count(hash) != 0) {
            return {};
        }
        // The hash of a P-384 ChainLock does not cover its certificate, so it is remembered only
        // once the certificate has verified: a bad one must not hide the good one.
        if (!clsig.IsP384()) {
            seenChainLocks.insert({hash, GetTime<std::chrono::seconds>()});
        }

        // Height is checked twice: preliminary (for optimization) and inside
        // UpdateBestChainlock, as this mutex is not kept during validation.
        if (clsig.getHeight() <= best_height) {
            // Remember the hash so AlreadyHave() suppresses repeated requests
            // for stale CLSIG announcements.
            return {};
        }
    }

    const CBlockIndex* pindex_start = WITH_LOCK(::cs_main,
        return llmq::SelectQuorumForSigningStartBlock(m_chainman.ActiveChain(), clsig.getHeight()));
    if (const auto ret = chainlock::VerifyChainLock(Params().GetConsensus(), qman, clsig, pindex_start);
        ret != llmq::VerifyRecSigStatus::Valid) {
        LogPrint(BCLog::CHAINLOCKS, "ChainlockHandler::%s -- invalid CLSIG (%s), status=%d peer=%d\n", __func__,
                 clsig.ToString(), std23::to_underlying(ret), from);
        if (from != -1) {
            return MisbehavingError{10};
        }
        return {};
    }
    if (pindex == nullptr) {
        // The block may have arrived meanwhile, and then no header notification follows
        LOCK(::cs_main);
        pindex = m_chainman.m_blockman.LookupBlockIndex(clsig.getBlockHash());
        if (pindex != nullptr && pindex->nHeight == clsig.getHeight() &&
            llmq::TryGetP384Stage(pindex->pprev, m_chainman) != known_stage) {
            return {};
        }
    }
    if (clsig.IsP384()) {
        // Remembered only once it has both verified and kept its role: what is dropped above
        // is looked at again when it is offered again
        LOCK(cs);
        seenChainLocks.insert({hash, GetTime<std::chrono::seconds>()});
    }

    if (!decides) {
        if (!m_chainlocks.UpdateShadowP384Chainlock(clsig, pindex)) return {};
        LogPrint(BCLog::CHAINLOCKS, "ChainlockHandler::%s -- processed new shadow CLSIG (%s), peer=%d\n", __func__,
                 clsig.ToString(), from);
        return CInv{MSG_P384_CLSIG, hash};
    }

    if (!m_chainlocks.UpdateBestChainlock(hash, clsig, pindex)) return {};

    if (pindex) {
        scheduler->scheduleFromNow(
            [&]() {
                CheckActiveState();
                EnforceBestChainLock();
            },
            std::chrono::seconds{0});

        LogPrint(BCLog::CHAINLOCKS, "ChainlockHandler::%s -- processed new CLSIG (%s), peer=%d\n", __func__,
                 clsig.ToString(), from);
    }
    const CInv clsig_inv(clsig.IsP384() ? MSG_P384_CLSIG : MSG_CLSIG, hash);
    return clsig_inv;
}

void ChainlockHandler::UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload)
{
    if (pindexNew == pindexFork) // blocks were disconnected without any new ones
        return;
    if (fInitialDownload) return;

    // TODO: reconsider removing scheduler from here, because UpdatedBlockTip is already async call from notification
    // scheduler don't call TrySignChainTip directly but instead let the scheduler call it. This way we ensure that
    // cs_main is never locked and TrySignChainTip is not called twice in parallel. Also avoids recursive calls due to
    // EnforceBestChainLock switching chains.
    // atomic[If tryLockChainTipScheduled is false, do (set it to true] and schedule signing).

    if (bool expected = false; tryLockChainTipScheduled.compare_exchange_strong(expected, true)) {
        scheduler->scheduleFromNow(
            [&]() {
                CheckActiveState();
                EnforceBestChainLock();
                Cleanup();
                tryLockChainTipScheduled = false;
            },
            std::chrono::seconds{0});
    }
}

void ChainlockHandler::CheckActiveState()
{
    bool oldIsEnabled = isEnabled;
    isEnabled = m_chainlocks.IsEnabled();

    if (!oldIsEnabled && isEnabled) {
        // ChainLocks got activated just recently, but it's possible that it was already running before, leaving
        // us with some stale values which we should not try to enforce anymore (there probably was a good reason
        // to disable spork19)
        LOCK(cs);
        m_chainlocks.ResetChainlock();
        lastNotifyChainLockBlockIndex = nullptr;
    }
}

void ChainlockHandler::TransactionAddedToMempool(const CTransactionRef& tx, int64_t nAcceptTime, uint64_t)
{
    if (tx->IsCoinBase() || tx->vin.empty()) {
        return;
    }

    LOCK(cs);
    txFirstSeenTime.emplace(tx->GetHash(), nAcceptTime);
}

void ChainlockHandler::AcceptedBlockHeader(const CBlockIndex* pindexNew)
{
    if (llmq::IsP384DeploymentPossible(m_chainman.GetConsensus())) {
        // A ChainLock that came before its block was given its role as if the block extended the
        // active chain. It is attached to the block only if the block's own chain gives it the
        // same role.
        const uint256 hash{pindexNew->GetBlockHash()};
        const auto best{m_chainlocks.GetBestChainLock()};
        const auto shadow{m_chainlocks.GetBestP384Chainlock().first};
        const bool is_best{!best.IsNull() && best.getBlockHash() == hash};
        const bool is_shadow{!shadow.IsNull() && shadow.getBlockHash() == hash && !(is_best && best.IsP384())};
        if (is_best || is_shadow) {
            const auto stage{llmq::TryGetP384Stage(pindexNew->pprev, m_chainman)};
            if (!stage || (is_best && best.IsP384() != (*stage >= llmq::P384Stage::EXCLUSIVE)) ||
                (is_shadow && *stage != llmq::P384Stage::SHADOW)) {
                LogPrintf("ChainlockHandler::%s -- the ChainLock held for block %s does not have that role on the block's own chain, not attached\n",
                          __func__, hash.ToString());
                return;
            }
        }
    }
    m_chainlocks.AcceptedBlockHeader(pindexNew);
}

void ChainlockHandler::BlockConnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex)
{
    if (!m_mn_sync.IsBlockchainSynced()) {
        return;
    }

    // We listen for BlockConnected so that we can collect all TX ids of all included TXs of newly received blocks
    int64_t curTime = GetTime<std::chrono::seconds>().count();
    {
        LOCK(cs);
        for (const auto& tx : pblock->vtx) {
            if (!tx->IsCoinBase() && !tx->vin.empty()) {
                txFirstSeenTime.emplace(tx->GetHash(), curTime);
            }
        }
    }
}

bool ChainlockHandler::IsTxSafeForMining(const uint256& txid) const
{
    auto tx_age{0s};
    {
        LOCK(cs);
        auto it = txFirstSeenTime.find(txid);
        if (it != txFirstSeenTime.end()) {
            tx_age = GetTime<std::chrono::seconds>() - it->second;
        }
    }

    return tx_age >= WAIT_FOR_ISLOCK_TIMEOUT;
}

// WARNING: cs_main and cs should not be held!
// This should also not be called from validation signals, as this might result in recursive calls
void ChainlockHandler::EnforceBestChainLock()
{
    if (!isEnabled) {
        return;
    }

    AssertLockNotHeld(cs);
    AssertLockNotHeld(cs_main);


    auto [clsig, currentBestChainLockBlockIndex] = m_chainlocks.GetBestChainlockWithPindex();
    if (currentBestChainLockBlockIndex == nullptr) {
        // we don't have the header/block, so we can't do anything right now
        return;
    }

    BlockValidationState dummy_state;

    // Go backwards through the chain referenced by clsig until we find a block that is part of the main chain.
    // For each of these blocks, check if there are children that are NOT part of the chain referenced by clsig
    // and mark all of them as conflicting.
    LogPrint(BCLog::CHAINLOCKS, "ChainlockHandler::%s -- enforcing block %s via CLSIG (%s)\n", __func__,
             currentBestChainLockBlockIndex->GetBlockHash().ToString(), clsig.ToString());
    m_chainman.ActiveChainstate().EnforceBlock(dummy_state, currentBestChainLockBlockIndex);


    if (/*activateNeeded =*/WITH_LOCK(::cs_main, return m_chainman.ActiveTip()->GetAncestor(
                                                     currentBestChainLockBlockIndex->nHeight)) !=
        currentBestChainLockBlockIndex) {
        if (!m_chainman.ActiveChainstate().ActivateBestChain(dummy_state)) {
            LogPrintf("ChainlockHandler::%s -- ActivateBestChain failed: %s\n", __func__, dummy_state.ToString());
            return;
        }
        LOCK(::cs_main);
        if (m_chainman.ActiveTip()->GetAncestor(currentBestChainLockBlockIndex->nHeight) != currentBestChainLockBlockIndex) {
            return;
        }
    }

    {
        LOCK(cs);
        if (lastNotifyChainLockBlockIndex == currentBestChainLockBlockIndex) return;
        lastNotifyChainLockBlockIndex = currentBestChainLockBlockIndex;
    }

    GetMainSignals().NotifyChainLock(currentBestChainLockBlockIndex, std::make_shared<chainlock::ChainLockSig>(clsig),
                                     clsig.ToString());
    uiInterface.NotifyChainLock(clsig.getBlockHash().ToString(), clsig.getHeight());
    ::g_stats_client->gauge("chainlocks.blockHeight", clsig.getHeight(), 1.0f);
}

void ChainlockHandler::CleanupFromSigner(const std::vector<std::shared_ptr<Uint256HashSet>>& cleanup_txes)
{
    LOCK(cs);
    for (const auto& tx : cleanup_txes) {
        for (const uint256& txid : *tx) {
            txFirstSeenTime.erase(txid);
        }
    }
}

void ChainlockHandler::Cleanup()
{
    constexpr auto CLEANUP_INTERVAL{30s};
    if (!m_mn_sync.IsBlockchainSynced()) {
        return;
    }

    if (!cleanupThrottler.TryCleanup(CLEANUP_INTERVAL)) {
        return;
    }

    {
        LOCK(cs);
        for (auto it = seenChainLocks.begin(); it != seenChainLocks.end();) {
            if (GetTime<std::chrono::seconds>() - it->second >= CLEANUP_SEEN_TIMEOUT) {
                const auto hash = it->first;
                ++it;
                seenChainLocks.erase(hash);
            } else {
                ++it;
            }
        }
    }

    LOCK(::cs_main);
    LOCK2(mempool.cs, cs); // need mempool.cs due to GetTransaction calls
    for (auto it = txFirstSeenTime.begin(); it != txFirstSeenTime.end();) {
        uint256 hashBlock;
        if (auto tx = GetTransaction(nullptr, &mempool, it->first, hashBlock, m_chainman.m_blockman); !tx) {
            // tx has vanished, probably due to conflicts
            it = txFirstSeenTime.erase(it);
        } else if (!hashBlock.IsNull()) {
            const auto* pindex = m_chainman.m_blockman.LookupBlockIndex(hashBlock);
            assert(pindex); // GetTransaction gave us that hashBlock, it should resolve to a valid block index
            if (m_chainman.ActiveTip()->GetAncestor(pindex->nHeight) == pindex &&
                m_chainman.ActiveChain().Height() - pindex->nHeight > chainlock::TX_CONFIRM_THRESHOLD) {
                // tx is sufficiently deep, we can stop tracking it
                it = txFirstSeenTime.erase(it);
            } else {
                ++it;
            }
        } else {
            ++it;
        }
    }
}

} // namespace chainlock

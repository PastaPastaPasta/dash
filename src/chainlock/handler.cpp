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
#include <evo/evochainstate.h>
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
//! A peer is not scored for a ChainLock that this node cannot judge, and gets one looked at per this interval
static constexpr auto UNJUDGED_CHAINLOCK_INTERVAL{1min};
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

ChainlockHandler::VerificationStart ChainlockHandler::SelectVerificationStart(const chainlock::ChainLockSig& clsig) const
{
    LOCK(::cs_main);
    VerificationStart ret;
    const CBlockIndex* const pindex{m_chainman.m_blockman.LookupBlockIndex(clsig.getBlockHash())};
    if (pindex != nullptr && pindex->nHeight == clsig.getHeight()) ret.signed_block = pindex;
    if (!IsP384InPlay(clsig)) {
        // (dormancy) as it always was
        ret.start = llmq::SelectQuorumForSigningStartBlock(m_chainman.ActiveChain(), clsig.getHeight());
        return ret;
    }
    if (ret.signed_block != nullptr) {
        ret.start = clsig.getHeight() >= llmq::SIGN_HEIGHT_OFFSET ? ret.signed_block->GetAncestor(clsig.getHeight() - llmq::SIGN_HEIGHT_OFFSET) : nullptr;
        ret.authoritative = ret.start != nullptr && m_chainman.ActiveChain().Contains(ret.start);
    } else {
        // A block this node does not have: taken to extend the active chain, which it may not
        ret.start = llmq::SelectQuorumForSigningStartBlock(m_chainman.ActiveChain(), clsig.getHeight());
        ret.authoritative = false;
    }
    return ret;
}

llmq::VerifyRecSigStatus ChainlockHandler::VerifyFrom(const VerificationStart& start, const chainlock::ChainLockSig& clsig,
                                                       const llmq::CQuorumManager& qman) const
{
    try {
        return chainlock::VerifyChainLock(Params().GetConsensus(), qman, clsig, start.start);
    } catch (const llmq::P384SwitchRecordError&) {
        // The start block is on a chain whose switch checks this node has not made
        if (start.authoritative) throw;
        return llmq::VerifyRecSigStatus::NoQuorum;
    }
}

bool ChainlockHandler::AllowUnjudgedChainLock(const NodeId from)
{
    if (from == -1) return true;
    const auto now{GetTime<std::chrono::seconds>()};
    LOCK(cs);
    if (m_unjudged_from.size() > 1000) m_unjudged_from.clear();
    const auto [it, inserted]{m_unjudged_from.try_emplace(from, now)};
    if (inserted) return true;
    if (now - it->second < UNJUDGED_CHAINLOCK_INTERVAL) return false;
    it->second = now;
    return true;
}

MessageProcessingResult ChainlockHandler::ProcessNewChainLock(const NodeId from, const chainlock::ChainLockSig& clsig,
                                                              const llmq::CQuorumManager& qman, const uint256& hash)
{
    return ProcessChainLock(from, clsig, qman, hash, /*held=*/false);
}

void ChainlockHandler::ReprocessHeldChainLocks(const uint256* block_hash)
{
    for (const auto& [hash, clsig] : m_chainlocks.TakeHeldChainlocks(block_hash)) {
        // announced when it was held; what is still undecided is held again
        (void)ProcessChainLock(/*from=*/-1, clsig, *m_chainman.ActiveEvo().qman, hash, /*held=*/true);
    }
}

bool ChainlockHandler::IsP384InPlay(const chainlock::ChainLockSig& clsig) const
{
    if (!llmq::IsP384DeploymentPossible(m_chainman.GetConsensus())) return false;
    if (Consensus::g_p384_active_at_tip || clsig.IsP384()) return true;
    LOCK(::cs_main);
    const CBlockIndex* const pindex{m_chainman.m_blockman.LookupBlockIndex(clsig.getBlockHash())};
    // (a block this node does not have is taken to extend the active chain, as ever: the
    // quorum that signed is looked for a few blocks below its height on that chain)
    if (pindex == nullptr || pindex->nHeight != clsig.getHeight()) return false;
    return llmq::TryGetP384Stage(pindex->pprev, m_chainman) != llmq::P384Stage::INACTIVE;
}

MessageProcessingResult ChainlockHandler::ProcessChainLockBeforeP384(const NodeId from, const chainlock::ChainLockSig& clsig,
                                                                     const llmq::CQuorumManager& qman, const uint256& hash,
                                                                     const bool held)
{
    {
        LOCK(cs);
        // (one that was held was remembered then, and has not been processed)
        if (!held && seenChainLocks.count(hash) != 0) {
            return {};
        }
        seenChainLocks.insert({hash, GetTime<std::chrono::seconds>()});

        // Height is checked twice: preliminary (for optimization) and inside
        // UpdateBestChainlock, as this mutex is not kept during validation.
        if (clsig.getHeight() <= m_chainlocks.GetBestChainLockHeight()) {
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

    const CBlockIndex* pindex = WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(clsig.getBlockHash()));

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
    const CInv clsig_inv(MSG_CLSIG, hash);
    return clsig_inv;
}

MessageProcessingResult ChainlockHandler::ProcessChainLock(const NodeId from, const chainlock::ChainLockSig& clsig,
                                                           const llmq::CQuorumManager& qman, const uint256& hash,
                                                           const bool held)
{
    CheckActiveState();

    if (!IsP384InPlay(clsig)) return ProcessChainLockBeforeP384(from, clsig, qman, hash, held);

    // Which scheme decides for the block this ChainLock signs. BLS decides until the P-384
    // deployment reaches its exclusive stage; from its shadow stage on, P-384 ChainLocks exist
    // next to the BLS ones without deciding anything. The stage is that of the signed block on
    // its own chain: two chains can start the exclusive stage at different heights.
    //
    // Where the deployment has a say (IsP384InPlay), a ChainLock gets a role only once its block is known
    // and the stage of that block's chain is. Until then a ChainLock that verified is held, and
    // looked at again when the header comes or the tip moves: a role that was guessed from the
    // active chain could be wrong, and a ChainLock with a wrong role would keep later ones out.
    const VerificationStart start{SelectVerificationStart(clsig)};
    const CBlockIndex* pindex{start.signed_block};
    std::optional<llmq::P384Stage> known_stage;
    {
        LOCK(::cs_main);
        if (pindex != nullptr) {
            known_stage = llmq::TryGetP384Stage(pindex->pprev, m_chainman);
        } else {
            try {
                known_stage = llmq::GetP384StageAtHeight(clsig.getHeight(), m_chainman.ActiveTip(), m_chainman);
            } catch (const llmq::P384SwitchRecordError&) {
            }
        }
    }
    // The role is decided now, or the ChainLock is held for later, or it is of no use
    const bool role_known{known_stage.has_value() && pindex != nullptr};
    if (!known_stage && !(pindex != nullptr && clsig.IsP384())) {
        // The chain of the signed block has passed a switch check that this node has not made
        // (it never connected that chain), and whether BLS quorums still sign there is not
        // known. Nothing is concluded from the ChainLock, and nothing about the peer; it is not
        // remembered, so it is looked at again when it comes again.
        LogPrint(BCLog::CHAINLOCKS, "ChainlockHandler::%s -- CLSIG (%s) for a block on a chain whose stage is not known here, peer=%d\n",
                 __func__, clsig.ToString(), from);
        return {};
    }
    const llmq::P384Stage stage{known_stage.value_or(llmq::P384Stage::SHADOW)};
    const bool decides{clsig.IsP384() == (stage >= llmq::P384Stage::EXCLUSIVE)};
    if (known_stage && (clsig.IsP384() ? stage < llmq::P384Stage::SHADOW : !decides)) {
        LogPrint(BCLog::CHAINLOCKS, "ChainlockHandler::%s -- CLSIG (%s) of a scheme that does not sign at its height, stage=%s peer=%d\n",
                 __func__, clsig.ToString(), std::string{llmq::ToString(stage)}, from);
        return {};
    }
    // A BLS ChainLock is compared with the best BLS one: once a P-384 ChainLock decides, the last
    // BLS one (which the coinbase goes on carrying) can still be learned. A P-384 ChainLock whose
    // role is not known is compared with the lower of the two it could replace.
    const int32_t best_height{!clsig.IsP384() ? m_chainlocks.GetBestBLSChainlock().getHeight()
                              : !role_known   ? std::min(m_chainlocks.GetBestChainLockHeight(), m_chainlocks.GetBestP384Chainlock().first.getHeight())
                              : decides       ? m_chainlocks.GetBestChainLockHeight()
                                              : m_chainlocks.GetBestP384Chainlock().first.getHeight()};

    // A ChainLock is remembered before it is verified only where its hash covers its signature
    // and this node can judge it: a bad one must not hide the good one.
    const bool remember_first{!clsig.IsP384() && start.authoritative};
    {
        LOCK(cs);
        if (!held && seenChainLocks.count(hash) != 0) {
            return {};
        }
        if (remember_first) {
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

    if (!start.authoritative && !held && !AllowUnjudgedChainLock(from)) {
        return {};
    }
    if (const auto ret = VerifyFrom(start, clsig, qman); ret != llmq::VerifyRecSigStatus::Valid) {
        LogPrint(BCLog::CHAINLOCKS, "ChainlockHandler::%s -- invalid CLSIG (%s), status=%d peer=%d%s\n", __func__,
                 clsig.ToString(), std23::to_underlying(ret), from, start.authoritative ? "" : " (not judged: its chain is not this node's)");
        if (from != -1 && ret == llmq::VerifyRecSigStatus::Crafted) {
            // Evaluations of members and one that is none: it was put together to cost a whole
            // verification, whatever chain its block is on. The one sender is not heard again.
            return MisbehavingError{100, "crafted P-384 ChainLock"};
        }
        if (from != -1 && start.authoritative) {
            return MisbehavingError{10};
        }
        return {};
    }
    if (!remember_first) {
        // Remembered only once it has verified: what is dropped above is looked at again when
        // it is offered again
        LOCK(cs);
        seenChainLocks.insert({hash, GetTime<std::chrono::seconds>()});
    }
    if (!role_known) {
        m_chainlocks.HoldChainlock(hash, clsig);
        LogPrint(BCLog::CHAINLOCKS, "ChainlockHandler::%s -- CLSIG (%s) verified and held: %s, peer=%d\n", __func__, clsig.ToString(),
                 pindex == nullptr ? "its block is not known" : "the stage of its block's chain is not known", from);
        if (pindex == nullptr && WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(clsig.getBlockHash()) != nullptr)) {
            // the header came while this ChainLock was being verified, and its notification found nothing held
            scheduler->scheduleFromNow([&, block_hash = clsig.getBlockHash()]() { ReprocessHeldChainLocks(&block_hash); }, std::chrono::seconds{0});
        }
        return held ? MessageProcessingResult{} : MessageProcessingResult{CInv{clsig.IsP384() ? MSG_P384_CLSIG : MSG_CLSIG, hash}};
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
                ReprocessHeldChainLocks(nullptr);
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
    m_chainlocks.AcceptedBlockHeader(pindexNew);
    if (m_chainlocks.HoldsChainlockOf(pindexNew->GetBlockHash())) {
        // A ChainLock that came before its block was held without a role. Now its chain is known.
        scheduler->scheduleFromNow([&, block_hash = pindexNew->GetBlockHash()]() { ReprocessHeldChainLocks(&block_hash); },
                                   std::chrono::seconds{0});
    }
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

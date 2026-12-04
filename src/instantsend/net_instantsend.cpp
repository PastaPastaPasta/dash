// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/net_instantsend.h>

#include <bls/bls_batchverifier.h>
#include <chainlock/chainlock.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <cxxtimer.hpp>
#include <evo/snapshot_types.h>
#include <instantsend/instantsend.h>
#include <instantsend/lock.h>
#include <instantsend/signing.h>
#include <llmq/commitment.h>
#include <llmq/p384_stage.h>
#include <llmq/quorumsman.h>
#include <llmq/signhash.h>
#include <llmq/signing.h>
#include <llmq/signing_shares.h>
#include <masternode/sync.h>
#include <node/interface_ui.h>
#include <util/thread.h>
#include <validation.h>

#include <chrono>
#include <set>

// Forward declaration to break dependency over node/transaction.h
namespace node {
class BlockManager;
CTransactionRef GetTransaction(const CBlockIndex* const block_index, const CTxMemPool* const mempool,
                               const uint256& hash, uint256& hashBlock, const BlockManager& blockman);
} // namespace node

using node::GetTransaction;
namespace {
constexpr int BATCH_VERIFIER_SOURCE_THRESHOLD{8};
constexpr int INVALID_ISLOCK_MISBEHAVIOR_SCORE{100};
constexpr int UNKNOWN_CYCLE_HASH_MISBEHAVIOR_SCORE{1};
constexpr int OLD_ACTIVE_SET_FAILURE_MISBEHAVIOR_SCORE{20};
constexpr auto WORK_THREAD_SLEEP_INTERVAL{std::chrono::milliseconds{100}};
//! A transaction that the P-384 quorum is asked to lock and that has no lock after this long is signed for again
constexpr auto RELOCK_RETRY_AFTER{std::chrono::seconds{30}};
//! How long the signing sessions of a transaction go on counting at the peers once its lock is there (they are cleaned up every few seconds)
constexpr auto RELOCK_SESSIONS_LINGER{std::chrono::seconds{8}};
} // namespace

static std::optional<int> GetBlockHeight(llmq::CInstantSendManager& is_manager, const Chainstate& chainstate,
                                         const uint256& hash)
{
    if (hash.IsNull()) {
        return std::nullopt;
    }
    auto ret = is_manager.GetCachedHeight(hash);
    if (ret) return ret;

    const CBlockIndex* pindex = WITH_LOCK(::cs_main, return chainstate.m_blockman.LookupBlockIndex(hash));
    if (pindex == nullptr) {
        return std::nullopt;
    }
    is_manager.CacheBlockHeight(pindex);
    return pindex->nHeight;
}

struct NetInstantSend::BatchVerificationData {
    CBLSBatchVerifier<NodeId, uint256> batchVerifier{false, true, BATCH_VERIFIER_SOURCE_THRESHOLD};
    Uint256HashMap<llmq::CRecoveredSig> recSigs;
    //! Locks whose own signature was checked, by the batch verifier or against a stored recovered signature.
    //! Any other lock of the batch is dropped.
    Uint256HashSet checked;
    //! Transactions for which a P-384 lock verified in this batch, and the locks left unverified
    //! because their transaction already has a lock. Those are dropped without a score.
    Uint256HashSet p384_locked_txids;
    Uint256HashSet redundant;
    size_t verifyCount{0};
    size_t alreadyVerified{0};
};

bool NetInstantSend::ValidateIncomingISLock(const instantsend::InstantSendLock& islock, NodeId node_id)
{
    if (!islock.TriviallyValid()) {
        m_peer_manager->PeerMisbehaving(node_id, INVALID_ISLOCK_MISBEHAVIOR_SCORE);
        return false;
    }

    return true;
}

std::optional<int> NetInstantSend::ResolveCycleHeight(const uint256& cycle_hash)
{
    auto cycle_height = GetBlockHeight(m_is_manager, m_chainman.ActiveChainstate(), cycle_hash);
    if (cycle_height) {
        return cycle_height;
    }

    const auto block_index = WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(cycle_hash));
    if (block_index == nullptr) {
        return std::nullopt;
    }

    m_is_manager.CacheBlockHeight(block_index);
    return block_index->nHeight;
}

bool NetInstantSend::ValidateDeterministicCycleHeight(
    int cycle_height,
    const Consensus::LLMQParams& llmq_params,
    NodeId node_id)
{
    // Deterministic islocks MUST use rotation based llmq
    if (cycle_height % llmq_params.dkgInterval == 0) {
        return true;
    }

    m_peer_manager->PeerMisbehaving(node_id, INVALID_ISLOCK_MISBEHAVIOR_SCORE);
    return false;
}

std::unique_ptr<NetInstantSend::BatchVerificationData> NetInstantSend::BuildVerificationBatch(
    const Consensus::LLMQParams& llmq_params, int signOffset, bool ban,
    const std::vector<instantsend::PendingISLockEntry>& pend)
{
    auto data = std::make_unique<BatchVerificationData>();

    const CChain& active_chain = *WITH_LOCK(::cs_main, return &m_chainman.ActiveChain());

    for (const auto& pending : pend) {
        const auto& hash = pending.islock_hash;
        auto nodeId = pending.node_id;
        const auto& islock = pending.islock;

        // The caller hands over the locks of one scheme with that scheme's quorum type
        const bool is_p384{Consensus::IsLLMQTypeP384(llmq_params.type)};
        if (is_p384 && data->batchVerifier.badSources.count(nodeId) != 0) {
            // A peer's first bad certificate ends its turn: its others are not verified
            continue;
        }
        if (is_p384 && (data->p384_locked_txids.count(islock->txid) != 0 || m_is_manager.HasP384Lock(islock->txid) ||
                        (!pending.verified && m_is_manager.HasWaitingP384Lock(islock->txid)))) {
            // Another certificate for a transaction whose lock this node holds (installed, or
            // verified and waiting for the transaction), or verified earlier in this batch (see
            // ProcessMessage)
            data->redundant.emplace(hash);
            continue;
        }
        CBLSSignature sig;
        if (!is_p384) {
            sig = islock->sig.Get();
            if (!sig.IsValid()) {
                data->batchVerifier.badSources.emplace(nodeId);
                continue;
            }
        }

        auto id = islock->GetRequestId();

        auto cycleHeightOpt = GetBlockHeight(m_is_manager, m_chainman.ActiveChainstate(), islock->cycleHash);
        if (!cycleHeightOpt) {
            data->batchVerifier.badSources.emplace(nodeId);
            continue;
        }

        const auto dkgInterval = llmq_params.dkgInterval;
        const CBlockIndex* pindex_start{nullptr};
        {
            // The cutoff and the start block must come from one view of the chain: with a tip height that trails
            // the chain, a lock of the previous cycle would be checked against the quorums that replaced its own.
            LOCK(::cs_main);
            const int next_cycle_height = *cycleHeightOpt + dkgInterval;
            const int sign_height = next_cycle_height < active_chain.Height() ? next_cycle_height - 1 : -1;
            pindex_start = llmq::SelectQuorumForSigningStartBlock(active_chain, sign_height, signOffset);
        }
        // For RegTest non-rotating quorum cycleHash has directly quorum hash
        llmq::CQuorumCPtr quorum;
        try {
            quorum = llmq_params.useRotation ? llmq::SelectQuorumForSigning(llmq_params, m_qman, id, pindex_start)
                                             : m_qman.GetQuorum(llmq_params.type, islock->cycleHash);
        } catch (const evo::LocalStateError& e) {
            // A snapshot chainstate lacks the quorums of a cycle far below its base: that says nothing about
            // the lock or the peer, so the lock is dropped without a score.
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: cannot select a quorum: %s\n",
                     __func__, islock->txid.ToString(), hash.ToString(), e.what());
            continue;
        }

        if (!quorum) {
            // Different cycle hashes can select different quorums within the same batch.
            data->batchVerifier.badMessages.emplace(hash);
            continue;
        }
        // The banning pass selects from the previous active set, which never belongs to the lock's cycle.
        if (llmq_params.useRotation && !ban &&
            instantsend::GetCycleHash(*quorum->m_quorum_base_block_index, dkgInterval) != islock->cycleHash) {
            // Left unchecked, so it is dropped without a score or a retry: peers that predate this check accept
            // and relay such locks.
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: noncanonical cycleHash, peer=%d\n",
                     __func__, islock->txid.ToString(), hash.ToString(), nodeId);
            continue;
        }
        llmq::CRecoveredSig recovered_sig;
        if (m_sigman.GetRecoveredSig(llmq_params.type, id, islock->txid, recovered_sig) &&
            recovered_sig.getQuorumHash() == quorum->qc->quorumHash &&
            (is_p384 ? recovered_sig.p384Cert != nullptr && *recovered_sig.p384Cert == islock->p384Cert
                     : recovered_sig.sig.Get() == sig)) {
            data->alreadyVerified++;
            data->checked.emplace(hash);
            if (is_p384) data->p384_locked_txids.emplace(islock->txid);
            continue;
        }

        uint256 signHash = llmq::SignHash{llmq_params.type, quorum->qc->quorumHash, id, islock->txid}.Get();
        data->verifyCount++;
        data->checked.emplace(hash);
        if (is_p384) {
            // A certificate is checked on its own; there is nothing to batch
            if (!quorum->VerifyP384(signHash, islock->p384Cert)) {
                data->batchVerifier.badSources.emplace(nodeId);
                data->batchVerifier.badMessages.emplace(hash);
                continue;
            }
            data->p384_locked_txids.emplace(islock->txid);
        } else {
            data->batchVerifier.PushMessage(nodeId, hash, signHash, sig, quorum->qc->quorumPublicKey);
        }

        // We can reconstruct the CRecoveredSig objects from the islock and pass it to the signing manager, which
        // avoids unnecessary double-verification of the signature. We however only do this when verification here
        // turns out to be good (which is checked further down)
        const bool scoring_only{ban && llmq_params.useRotation};
        if (!scoring_only && !m_sigman.HasRecoveredSigForId(llmq_params.type, id)) {
            if (is_p384) {
                data->recSigs.try_emplace(hash, llmq::CRecoveredSig(llmq_params.type, quorum->qc->quorumHash, id, islock->txid,
                                                                    islock->p384Cert, quorum->qc->quorumVvecHash));
            } else {
                data->recSigs.try_emplace(hash, llmq::CRecoveredSig(llmq_params.type, quorum->qc->quorumHash, id, islock->txid,
                                                                    islock->sig));
            }
        }
    }

    return data;
}

Uint256HashSet NetInstantSend::ApplyVerificationResults(
    const Consensus::LLMQParams& llmq_params,
    bool ban,
    BatchVerificationData& data,
    const std::vector<instantsend::PendingISLockEntry>& pend)
{
    Uint256HashSet badISLocks;
    std::set<NodeId> penalized;
    if (Consensus::IsLLMQTypeP384(llmq_params.type) && !data.batchVerifier.badSources.empty()) {
        // nor are the ones of that peer that wait for a later batch
        m_is_manager.DropPendingP384LocksFrom(data.batchVerifier.badSources);
    }

    for (const auto& pending : pend) {
        const auto& hash = pending.islock_hash;
        auto nodeId = pending.node_id;
        const auto& islock = pending.islock;

        if (data.redundant.count(hash) != 0) continue;
        const bool source_bad = data.batchVerifier.badSources.count(nodeId);
        const bool message_bad = data.batchVerifier.badMessages.count(hash);

        // A lock whose own signature was checked keeps its result when another lock from the same peer fails
        if (message_bad || !data.checked.count(hash)) {
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: verification failed, peer=%d\n",
                     __func__, islock->txid.ToString(), hash.ToString(), nodeId);
            if (ban && source_bad && penalized.emplace(nodeId).second) {
                // Let's not be too harsh, as the peer might simply be unlucky and might have sent us
                // an old lock which does not validate anymore due to changed quorums
                m_peer_manager->PeerMisbehaving(nodeId, OLD_ACTIVE_SET_FAILURE_MISBEHAVIOR_SCORE);
            }
            if (message_bad) {
                badISLocks.emplace(hash);
            }
            continue;
        }
        if (ban && llmq_params.useRotation) {
            // A signature of the previous active set does not make the lock valid; it only spares the peer.
            continue;
        }

        ProcessInstantSendLock(nodeId, hash, islock);

        // Pass a reconstructed recovered sig to the signing manager to avoid double-verification of the sig.
        auto it = data.recSigs.find(hash);
        if (it != data.recSigs.end()) {
            auto recSig = std::make_shared<llmq::CRecoveredSig>(std::move(it->second));
            if (!m_sigman.HasRecoveredSigForId(llmq_params.type, recSig->getId())) {
                LogPrint(BCLog::INSTANTSEND,
                         "NetInstantSend::%s -- txid=%s, islock=%s: "
                         "passing reconstructed recSig to signing mgr, peer=%d\n",
                         __func__, islock->txid.ToString(), hash.ToString(), nodeId);
                m_sigman.PushReconstructedRecoveredSig(recSig);
            }
        }
    }

    return badISLocks;
}

namespace {
//! The quorum type whose members signed this lock
Consensus::LLMQType LockLLMQType(const instantsend::InstantSendLock& islock)
{
    return islock.IsP384() ? Params().GetConsensus().llmqTypeInstantSendP384 : Params().GetConsensus().llmqTypeDIP0024InstantSend;
}

Uint256HashSet GetIdsFromLockable(const std::vector<COutPoint>& outpoints)
{
    Uint256HashSet ret{};
    ret.reserve(outpoints.size());
    for (const auto& outpoint : outpoints) {
        ret.emplace(instantsend::GenInputLockRequestId(outpoint));
    }
    return ret;
}
} // anonymous namespace

void NetInstantSend::ProcessMessage(CNode& pfrom, const std::string& msg_type, DataStream& vRecv)
{
    if (msg_type != NetMsgType::ISDLOCK) {
        return;
    }

    if (!m_is_manager.IsInstantSendEnabled()) return;

    auto islock = std::make_shared<instantsend::InstantSendLock>();
    vRecv >> *islock;

    const NodeId from = pfrom.GetId();

    // Reject oversized locks before any O(n) work (hashing, dedup). A consensus-valid
    // transaction -- and therefore a valid islock -- can never exceed MAX_INPUTS inputs,
    // so this cannot drop a legitimate lock.
    if (islock->inputs.size() > instantsend::InstantSendLock::MAX_INPUTS) {
        m_peer_manager->PeerMisbehaving(from, INVALID_ISLOCK_MISBEHAVIOR_SCORE);
        return;
    }

    uint256 hash = ::SerializeHash(*islock);

    WITH_LOCK(::cs_main, m_peer_manager->PeerEraseObjectRequest(from, CInv{MSG_ISDLOCK, hash}));

    if (!TakesLock(*islock)) {
        // Not scored: peers that predate this check accept and relay such locks, and a lock made
        // just before the switch of the P-384 deployment can arrive just after it.
        return;
    }
    if (islock->IsP384() && (m_is_manager.HasP384Lock(islock->txid) || m_is_manager.HasWaitingP384Lock(islock->txid))) {
        // Any threshold of members makes a valid certificate and a member can make any number of
        // proofs, so there are many valid locks of one transaction. They say the same thing: once
        // one is held the others are not worth their verification.
        return;
    }

    if (!ValidateIncomingISLock(*islock, from)) {
        return;
    }

    auto cycle_height = ResolveCycleHeight(islock->cycleHash);
    if (!cycle_height) {
        // Maybe we don't have the block yet or maybe some peer spams invalid values for cycleHash
        m_peer_manager->PeerMisbehaving(from, UNKNOWN_CYCLE_HASH_MISBEHAVIOR_SCORE);
        return;
    }

    const auto& llmq_params_opt = Params().GetLLMQ(LockLLMQType(*islock));
    assert(llmq_params_opt);
    if (!ValidateDeterministicCycleHeight(*cycle_height, *llmq_params_opt, from)) {
        return;
    }
    if (islock->IsP384() && !islock->p384Cert.HasShape(static_cast<size_t>(llmq_params_opt->size), static_cast<size_t>(llmq_params_opt->threshold))) {
        // Not the layout of a certificate of the quorum type: nobody makes one by mistake, and
        // what waits to be verified is bounded by the size its type gives it
        m_peer_manager->PeerMisbehaving(from, INVALID_ISLOCK_MISBEHAVIOR_SCORE);
        return;
    }

    if (!m_is_manager.AlreadyHave(CInv{MSG_ISDLOCK, hash})) {
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend -- ISDLOCK txid=%s, islock=%s: received islock, peer=%d\n",
                 islock->txid.ToString(), hash.ToString(), from);

        m_is_manager.EnqueueInstantSendLock(from, hash, std::move(islock));
        // Enqueued locks count as AlreadyHave, no need to request them from anyone anymore.
        WITH_LOCK(::cs_main, m_peer_manager->PeerForgetObjectRequest(CInv{MSG_ISDLOCK, hash}));
    }
}

void NetInstantSend::Start()
{
    // can't start new thread if we have one running already
    if (workThread.joinable()) {
        assert(false);
    }

    if (llmq::IsP384DeploymentPossible(m_chainman.GetConsensus())) {
        // What BLS locks are worth follows from the tip alone. A node that went down at any point
        // finds the locks it had and gives them the worth they have at its tip (and removes the
        // ones that the tip removes, if it went down before that was written). A masternode
        // takes up again what it was signing for.
        WITH_LOCK(::cs_main, m_is_manager.SetBLSLocks(llmq::GetBLSLocks(m_chainman.ActiveTip(), m_chainman)));
        BLSLocksChanged();
    }
    workThread = std::thread(&util::TraceThread, "isman", [this] { WorkThreadMain(); });
}

void NetInstantSend::Stop()
{
    // make sure to call Interrupt() first
    if (!workInterrupt) {
        assert(false);
    }

    if (workThread.joinable()) {
        workThread.join();
    }
}

Uint256HashSet NetInstantSend::ProcessPendingInstantSendLocks(
    const Consensus::LLMQParams& llmq_params, int signOffset, bool ban,
    const std::vector<instantsend::PendingISLockEntry>& pend)
{
    auto batch = BuildVerificationBatch(llmq_params, signOffset, ban, pend);
    if (!batch) return {};

    cxxtimer::Timer verifyTimer(true);
    batch->batchVerifier.Verify();
    verifyTimer.stop();

    LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- verified locks. count=%d, alreadyVerified=%d, vt=%d, nodes=%d\n",
             __func__, batch->verifyCount, batch->alreadyVerified,
             verifyTimer.count(), batch->batchVerifier.GetUniqueSourceCount());

    return ApplyVerificationResults(llmq_params, ban, *batch, pend);
}

void NetInstantSend::ProcessPendingISLocks(std::vector<instantsend::PendingISLockEntry>&& locks_to_process)
{
    // A BLS lock is not taken once the next block is of the exclusive stage of the P-384
    // deployment. That holds for one that was received before and is still waiting here, for its
    // verification or for its transaction: a BLS lock that was not installed by then is not
    // installed. (Otherwise whoever can forge BLS signatures could go on locking transactions
    // by naming a quorum of before the switch.) The ones that were installed bind nothing from
    // then on, see llmq::BLSLocks.
    {
        std::erase_if(locks_to_process, [&](const auto& pending) { return !TakesLock(*pending.islock); });
        if (locks_to_process.empty()) return;
    }
    if (const auto p384_begin{std::stable_partition(locks_to_process.begin(), locks_to_process.end(),
                                                    [](const auto& pending) { return !pending.islock->IsP384(); })};
        p384_begin != locks_to_process.end()) {
        std::vector<instantsend::PendingISLockEntry> p384_locks{std::make_move_iterator(p384_begin),
                                                                std::make_move_iterator(locks_to_process.end())};
        locks_to_process.erase(p384_begin, locks_to_process.end());
        ProcessPendingISLocksOfType(Params().GetConsensus().llmqTypeInstantSendP384, std::move(p384_locks));
    }
    if (!locks_to_process.empty()) {
        ProcessPendingISLocksOfType(Params().GetConsensus().llmqTypeDIP0024InstantSend, std::move(locks_to_process));
    }
    uiInterface.NotifyInstantSendChanged();
}

void NetInstantSend::ProcessPendingISLocksOfType(Consensus::LLMQType llmqType,
                                                 std::vector<instantsend::PendingISLockEntry>&& locks_to_process)
{
    const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
    assert(llmq_params_opt);
    const auto& llmq_params = llmq_params_opt.value();
    auto dkgInterval = llmq_params.dkgInterval;

    // First check against the current active set and don't ban
    auto bad_is_locks = ProcessPendingInstantSendLocks(llmq_params, /*signOffset=*/0, /*ban=*/false, locks_to_process);
    if (!bad_is_locks.empty()) {
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- doing verification on old active set\n", __func__);

        // filter out valid IS locks from "pend" - keep only bad ones
        std::vector<instantsend::PendingISLockEntry> still_pending;
        still_pending.reserve(bad_is_locks.size());
        for (auto& pending : locks_to_process) {
            if (bad_is_locks.contains(pending.islock_hash)) {
                still_pending.emplace_back(std::move(pending));
            }
        }
        // Now check against the previous active set, only to decide whether to ban: a lock that fails
        // here too has a forged signature, while one that passes is an altered copy of an older lock.
        // Without rotation there is no previous set: the same quorum is looked up again and may accept the lock
        ProcessPendingInstantSendLocks(llmq_params, dkgInterval, /*ban=*/true, still_pending);
    }
}

void NetInstantSend::ProcessInstantSendLock(NodeId from, const uint256& hash, const instantsend::InstantSendLockPtr& islock)
{
    LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: processing islock, peer=%d\n", __func__,
             islock->txid.ToString(), hash.ToString(), from);

    if (m_signer) {
        m_signer->ClearLockFromQueue(islock);
    }
    if (!m_is_manager.PreVerifyIsLock(hash, islock, from)) return;

    uint256 hashBlock{};
    auto tx = GetTransaction(nullptr, &m_mempool, islock->txid, hashBlock, m_chainman.m_blockman);
    const bool found_transaction{tx != nullptr};
    if (found_transaction && islock->inputs != instantsend::GetLockInputs(*tx)) {
        // A lock must pin exactly the transaction's lock inputs. For an asset unlock that is
        // the withdrawal's synthetic outpoint; anything else would poison conflict tracking of
        // unrelated coins. (Ordinary transactions can only fail this with a lock whose txid
        // does not match its inputs, which the signing quorum never produces.) A lock for a
        // transaction we do not have yet is parked and comes back through here once the
        // transaction arrives; until then its inputs are trusted like any quorum-signed lock's.
        LogPrintf("NetInstantSend::%s -- txid=%s, islock=%s: lock inputs do not match the transaction, peer=%d\n",
                  __func__, islock->txid.ToString(), hash.ToString(), from);
        return;
    }
    // we ignore failure here as we must be able to propagate the lock even if we don't have the TX locally
    const auto minedHeight = GetBlockHeight(m_is_manager, m_chainman.ActiveChainstate(), hashBlock);
    // Let's see if the TX that was locked by this islock is already mined in a ChainLocked block. If yes,
    // we can simply ignore the islock, as the ChainLock implies locking of all TXs in that chain
    if (found_transaction && minedHeight.has_value() && m_chainlocks.HasChainLock(*minedHeight, hashBlock)) {
        LogPrint(BCLog::INSTANTSEND,
                 "NetInstantSend::%s -- txlock=%s, islock=%s: dropping islock as it already got a "
                 "ChainLock in block %s, peer=%d\n",
                 __func__, islock->txid.ToString(), hash.ToString(), hashBlock.ToString(), from);
        return;
    }
    const auto keep = [&] {
        if (found_transaction) {
            m_is_manager.WriteNewISLock(hash, islock, minedHeight);
        } else {
            m_is_manager.AddPendingISLock(hash, islock, from);
        }
    };
    if (llmq::IsP384DeploymentPossible(m_chainman.GetConsensus())) {
        // The scheme was compared with the tip when the lock was taken from the queue, and the tip
        // may have moved while the lock was verified. What BLS locks are worth changes with the
        // tip under cs_main (Chainstate::UpdateTip), so the comparison and the write are one step
        // under it: no BLS lock is written once the next block is of the exclusive stage.
        LOCK(::cs_main);
        if (!islock->IsP384() && m_is_manager.GetBLSLocks() == llmq::BLSLocks::RETIRED) {
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: a BLS lock is not taken any more at this tip, peer=%d\n",
                     __func__, islock->txid.ToString(), hash.ToString(), from);
            return;
        }
        keep();
    } else {
        keep();
    }

    // This will also add children TXs to pendingRetryTxs
    m_is_manager.RemoveNonLockedTx(islock->txid, true);
    // We don't need the recovered sigs for the inputs anymore. This prevents unnecessary propagation of these sigs.
    // We only need the ISLOCK from now on to detect conflicts
    TruncateRecoveredSigsForInputs(*islock);
    ResolveBlockConflicts(hash, *islock);

    if (found_transaction) {
        RemoveMempoolConflictsForLock(hash, *islock);
        // Between the block that names the start of the exclusive stage and that start, a BLS
        // lock binds and is not yet something to act on: the transaction is reported as locked
        // with the lock of the P-384 quorum, which is asked for here.
        if (islock->IsP384() || m_is_manager.GetBLSLocks() == llmq::BLSLocks::BINDING) {
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- notify about lock %s for tx %s\n", __func__,
                     hash.ToString(), tx->GetHash().ToString());
            GetMainSignals().NotifyTransactionLock(tx, islock);
        } else {
            QueueRelock(islock->txid);
        }
        // bump m_mempool counter to make sure newly locked txes are picked up by getblocktemplate
        m_mempool.AddTransactionsUpdated(1);
    }

    CInv inv(MSG_ISDLOCK, hash);
    if (found_transaction) {
        m_peer_manager->PeerRelayInvFiltered(inv, *tx);
    } else {
        m_peer_manager->PeerRelayInvFiltered(inv, islock->txid);
        m_peer_manager->PeerAskPeersForTransaction(islock->txid);
    }
}

void NetInstantSend::WorkThreadMain()
{
    while (!workInterrupt) {
        ReconsiderRefusedBlocks();
        bool fMoreWork = [&]() -> bool {
            if (!m_is_manager.IsInstantSendEnabled()) return false;

            auto [more_work, locks] = m_is_manager.FetchPendingLocks();
            if (!locks.empty()) {
                ProcessPendingISLocks(std::move(locks));
            }
            if (m_signer) {
                m_signer->ProcessPendingRetryLockTxs(m_is_manager.PrepareTxToRetry());
                AdvanceRelocks();
            }
            return more_work;
        }();

        if (!fMoreWork && !workInterrupt.sleep_for(WORK_THREAD_SLEEP_INTERVAL)) {
            return;
        }
    }
}

void NetInstantSend::TransactionAddedToMempool(const CTransactionRef& tx, int64_t, uint64_t mempool_sequence)
{
    if (!m_is_manager.IsInstantSendEnabled() || !m_mn_sync.IsBlockchainSynced() || !instantsend::HasLockInputs(*tx)) {
        return;
    }

    instantsend::InstantSendLockPtr islock = m_is_manager.AttachISLockToTx(tx);
    if (islock == nullptr || !TakesLock(*islock)) {
        if (m_signer) {
            m_signer->ProcessTx(*tx, false, Params().GetConsensus());
        }
        // TX is not locked, so make sure it is tracked
        m_is_manager.AddNonLockedTx(tx, nullptr);
    } else {
        RemoveMempoolConflictsForLock(::SerializeHash(*islock), *islock);
    }
}

void NetInstantSend::ClearConflicting(const Uint256HashMap<CTransactionRef>& to_delete)
{
    for (const auto& [_, tx] : to_delete) {
        m_is_manager.RemoveNonLockedTx(tx->GetHash(), false);
        if (m_signer) {
            m_signer->ClearInputsFromQueue(GetIdsFromLockable(instantsend::GetLockInputs(*tx)));
        }
    }
}

void NetInstantSend::RemoveMempoolConflictsForLock(const uint256& hash, const instantsend::InstantSendLock& islock)
{
    Uint256HashMap<CTransactionRef> toDelete;

    {
        LOCK(m_mempool.cs);

        for (const auto& in : islock.inputs) {
            auto it = m_mempool.mapNextTx.find(in);
            if (it == m_mempool.mapNextTx.end()) {
                continue;
            }
            if (it->second->GetHash() != islock.txid) {
                toDelete.emplace(it->second->GetHash(), m_mempool.get(it->second->GetHash()));

                LogPrintf("%s -- txid=%s, mempool TX %s with input %s conflicts with islock=%s\n", __func__,
                          islock.txid.ToString(), it->second->GetHash().ToString(), in.ToStringShort(), hash.ToString());
            }
        }

        for (const auto& p : toDelete) {
            m_mempool.removeRecursive(*p.second, MemPoolRemovalReason::CONFLICT);
        }
        // Asset unlocks have no inputs, so mapNextTx cannot reveal another instance of the
        // locked withdrawal; the mempool tracks them by index instead.
        if (const auto locked_tx = m_mempool.get(islock.txid)) {
            m_mempool.removeAssetUnlockConflicts(*locked_tx);
        }
    }
    ClearConflicting(toDelete);
}

void NetInstantSend::SynchronousUpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork,
                                                bool fInitialDownload)
{
    m_is_manager.CacheTipHeight(pindexNew);
}

void NetInstantSend::UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload)
{
    bool fDIP0008Active = pindexNew->pprev && pindexNew->pprev->nHeight >= Params().GetConsensus().DIP0008Height;

    if (m_chainlocks.IsEnabled() && fDIP0008Active) {
        // Nothing to do here. We should keep all islocks and let chainlocks handle them.
        return;
    }

    int nConfirmedHeight = pindexNew->nHeight - Params().GetConsensus().nInstantSendKeepLock;
    const CBlockIndex* pindex = pindexNew->GetAncestor(nConfirmedHeight);

    if (pindex) {
        HandleFullyConfirmedBlock(pindex);
    }
}

void NetInstantSend::TransactionRemovedFromMempool(const CTransactionRef& tx, MemPoolRemovalReason reason,
                                                   uint64_t mempool_sequence)
{
    m_is_manager.TransactionIsRemoved(tx);
}

bool NetInstantSend::TakesLock(const instantsend::InstantSendLock& islock) const
{
    if (islock.IsP384()) {
        // From the stage in which the P-384 quorums sign, whatever this node's tip knows of the
        // switch: such a lock is announced once, and a node that is some blocks behind when it is
        // made must hold it when it has caught up.
        LOCK(::cs_main);
        return llmq::GetP384BaseStage(m_chainman.ActiveTip(), m_chainman) >= llmq::P384Stage::SHADOW;
    }
    return islock.nVersion == instantsend::InstantSendLock::CURRENT_VERSION && m_is_manager.GetBLSLocks() != llmq::BLSLocks::RETIRED;
}

// What BLS locks are worth follows from the tip (Chainstate::UpdateTip), and with it what a block
// and the mempool are held to. What follows a change is done here, after it:
//
// - To HANDOVER (the start of the exclusive stage is named) and to RETIRED (the next block is of
//   that stage): a masternode asks the P-384 quorum to lock every transaction that holds a BLS
//   lock and no P-384 one, mined or not; a ChainLock removes the ones it covers. In HANDOVER
//   those are the transactions that were locked before the naming block, with a switch period to
//   get through; in RETIRED it is what is left of them and of the last seconds before.
// - To RETIRED: such a transaction is without a lock again, and is tracked as one. A block that
//   was refused for a BLS lock only is looked at again.
// - Back to BINDING (the named height was withdrawn, or a reorganisation went below the naming
//   block): a BLS lock is something to act on again, and the wallet is told of the ones it was
//   not told of.
void NetInstantSend::BLSLocksChanged()
{
    // Transactions whose BLS lock went with the tip (the locks of the time since the stage was
    // named): without a lock, like any transaction that the P-384 quorums have not locked yet
    for (const uint256& txid : m_is_manager.TakeUnlockedAtHandover()) {
        uint256 block_hash{};
        const auto tx{GetTransaction(nullptr, &m_mempool, txid, block_hash, m_chainman.m_blockman)};
        if (tx == nullptr) continue;
        const CBlockIndex* const mined_in{block_hash.IsNull() ? nullptr : WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(block_hash))};
        m_is_manager.AddNonLockedTx(tx, mined_in);
        QueueRelock(txid);
    }

    const llmq::BLSLocks now{m_is_manager.GetBLSLocks()};
    const llmq::BLSLocks before{m_seen_bls_locks.exchange(now)};
    if (now == before || !m_is_manager.IsInstantSendEnabled()) return;
    LogPrintf("NetInstantSend::%s -- BLS InstantSend locks: %s\n", __func__,
              now == llmq::BLSLocks::BINDING ? "binding" : now == llmq::BLSLocks::HANDOVER ? "binding, the P-384 quorums lock next to them" : "retired");

    if (now == llmq::BLSLocks::BINDING) {
        WITH_LOCK(m_relock_mutex, m_relock_queue.clear(); m_relock_attempts.clear(); m_relocking.clear());
    }
    size_t count{0};
    for (const uint256& txid : m_is_manager.GetBLSLockedTxids()) {
        uint256 block_hash{};
        const auto tx{GetTransaction(nullptr, &m_mempool, txid, block_hash, m_chainman.m_blockman)};
        if (tx == nullptr) continue;
        ++count;
        if (now == llmq::BLSLocks::BINDING) {
            if (before == llmq::BLSLocks::HANDOVER) {
                if (const auto islock{m_is_manager.GetInstantSendLockByTxid(txid)}) GetMainSignals().NotifyTransactionLock(tx, islock);
            }
            continue;
        }
        if (now == llmq::BLSLocks::RETIRED) {
            const CBlockIndex* const mined_in{block_hash.IsNull() ? nullptr : WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(block_hash))};
            m_is_manager.AddNonLockedTx(tx, mined_in);
        }
        QueueRelock(txid);
    }
    LogPrintf("NetInstantSend::%s -- %d transactions hold a BLS lock and no P-384 one\n", __func__, count);

    // (looked at by the work thread: this is the thread of the validation callbacks, and making
    // a block the tip waits for that thread's queue)
    if (now == llmq::BLSLocks::RETIRED) m_reconsider_refused = true;
}

void NetInstantSend::ReconsiderRefusedBlocks()
{
    if (!m_reconsider_refused.exchange(false)) return;
    const std::vector<uint256> refused{m_is_manager.GetRefusedForBLSLock()};
    if (refused.empty()) return;
    for (const uint256& block_hash : refused) {
        LOCK(::cs_main);
        if (CBlockIndex* const pindex{m_chainman.ActiveChainstate().m_blockman.LookupBlockIndex(block_hash)}; pindex != nullptr) {
            LogPrintf("NetInstantSend::%s -- block %s was refused for a BLS lock, which is gone\n", __func__, block_hash.ToString());
            m_chainman.ActiveChainstate().ReconsiderRefusedBlock(pindex);
        }
    }
    BlockValidationState state;
    if (!m_chainman.ActiveChainstate().ActivateBestChain(state)) {
        LogPrintf("NetInstantSend::%s -- ActivateBestChain failed: %s\n", __func__, state.ToString());
    }
    // The note goes after the block index that it changed is on disk: a node that goes down in
    // between finds the note and looks at the blocks again
    m_chainman.ActiveChainstate().ForceFlushStateToDisk();
    m_is_manager.ForgetRefusedForBLSLock(refused);
}

void NetInstantSend::QueueRelock(const uint256& txid)
{
    if (m_signer == nullptr) return;
    LOCK(m_relock_mutex);
    if (m_relocking.count(txid) == 0) m_relock_queue.insert(txid);
}

void NetInstantSend::AdvanceRelocks()
{
    if (m_signer == nullptr) return;
    const Consensus::LLMQType llmqType{Params().GetConsensus().llmqTypeInstantSendP384};
    const auto llmq_params{llmqType == Consensus::LLMQType::LLMQ_NONE ? std::nullopt : Params().GetLLMQ(llmqType)};
    if (!llmq_params) return;

    //! the transaction, whether it holds a BLS lock, and whether it is signed for whatever was signed before
    std::vector<std::tuple<CTransactionRef, bool, bool>> to_sign;
    {
        LOCK(m_relock_mutex);
        if (m_relock_queue.empty() && m_relocking.empty()) return;
        if (m_is_manager.GetBLSLocks() == llmq::BLSLocks::BINDING) {
            m_relock_queue.clear();
            m_relock_attempts.clear();
            m_relocking.clear();
            return;
        }
        const auto now{SteadyClock::now()};
        size_t sessions{0};
        for (auto it{m_relocking.begin()}; it != m_relocking.end();) {
            Relock& relock{it->second};
            if (!relock.locked && m_is_manager.HasP384Lock(it->first)) relock.locked = now;
            // (a transaction that cannot be locked, since its parents are not, goes on being asked about)
            if (relock.locked ? now - *relock.locked > RELOCK_SESSIONS_LINGER : now - relock.started > RELOCK_RETRY_AFTER) {
                if (!relock.locked) {
                    m_relock_attempts[it->first] = relock.attempts;
                    m_relock_queue.insert(it->first);
                } else {
                    m_relock_attempts.erase(it->first);
                }
                it = m_relocking.erase(it);
                continue;
            }
            sessions += relock.sessions;
            ++it;
        }
        // Each transaction opens a session per input and one for the lock at every other member,
        // and a member drops the sessions of one sender beyond its limit. Well below that limit,
        // which other signing shares as well.
        const size_t budget{std::max<size_t>(llmq::CSigSharesManager::MaxSessionsPerPeer(*llmq_params) * 2 / 5, 8)};
        const bool retired{m_is_manager.GetBLSLocks() == llmq::BLSLocks::RETIRED};
        while (!m_relock_queue.empty()) {
            const uint256 txid{*m_relock_queue.begin()};
            const auto islock{m_is_manager.GetInstantSendLockByTxid(txid)};
            uint256 block_hash{};
            const auto tx{GetTransaction(nullptr, &m_mempool, txid, block_hash, m_chainman.m_blockman)};
            if (tx == nullptr || (islock != nullptr && islock->IsP384()) || (islock == nullptr && !retired) ||
                (!block_hash.IsNull() && m_chainlocks.HasChainLock(m_is_manager.GetCachedHeight(block_hash).value_or(-1), block_hash))) {
                // locked meanwhile, gone, under a ChainLock, or without the BLS lock that it is signed for by
                m_relock_queue.erase(m_relock_queue.begin());
                m_relock_attempts.erase(txid);
                continue;
            }
            const size_t needs{instantsend::GetLockInputs(*tx).size() + 1};
            if (sessions != 0 && sessions + needs > budget) break;
            m_relock_queue.erase(m_relock_queue.begin());
            const int attempts{m_relock_attempts[txid] + 1};
            m_relocking[txid] = Relock{.started = now, .sessions = needs, .attempts = attempts, .locked = std::nullopt};
            sessions += needs;
            to_sign.emplace_back(tx, islock != nullptr, attempts > 1 || !block_hash.IsNull());
            if (attempts > 1) {
                LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s: no P-384 lock yet, signing again (%d)\n", __func__, txid.ToString(), attempts);
            }
        }
    }
    for (const auto& [tx, holds_bls_lock, again] : to_sign) {
        if (holds_bls_lock) {
            m_signer->RelockWithP384(*tx);
        } else {
            // a transaction like any other in the exclusive stage: it is asked whether it can be locked
            m_signer->ProcessTx(*tx, /*fRetroactive=*/again, Params().GetConsensus());
        }
    }
}

void NetInstantSend::BlockConnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex)
{
    if (!m_is_manager.IsInstantSendEnabled()) {
        return;
    }

    m_is_manager.CacheTipHeight(pindex);

    BLSLocksChanged();

    if (m_mn_sync.IsBlockchainSynced()) {
        const bool has_chainlock = m_chainlocks.HasChainLock(pindex->nHeight, pindex->GetBlockHash());
        for (const auto& tx : pblock->vtx) {
            if (!instantsend::HasLockInputs(*tx)) {
                continue;
            }

            if (!m_is_manager.IsLocked(tx->GetHash()) && !has_chainlock) {
                // A mined asset unlock is not locked retroactively: its lock exists to make
                // pending withdrawals spendable, and ChainLocks do not wait for it. It is still
                // tracked so a lock binding its withdrawal index to another txid is detected.
                if (m_signer && !tx->vin.empty()) {
                    m_signer->ProcessTx(*tx, true, Params().GetConsensus());
                }
                // TX is not locked, so make sure it is tracked
                m_is_manager.AddNonLockedTx(tx, pindex);
            } else {
                // TX is locked, so make sure we don't track it anymore
                m_is_manager.RemoveNonLockedTx(tx->GetHash(), true);
            }
        }
        // The new tip may have moved a pending withdrawal into its height window or freed
        // enough of the credit pool limit for every pending withdrawal to fit
        m_is_manager.RetryUnminedAssetUnlocks();
    }
    m_is_manager.WriteBlockISLocks(pblock, pindex);
}

void NetInstantSend::BlockDisconnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindexDisconnected)
{
    m_is_manager.CacheDisconnectBlock(pindexDisconnected);
    m_is_manager.CacheTipHeight(pindexDisconnected->pprev);
    m_is_manager.RemoveBlockISLocks(pblock, pindexDisconnected);
    BLSLocksChanged();
}

void NetInstantSend::NotifyChainLock(const CBlockIndex* pindex, const std::shared_ptr<const chainlock::ChainLockSig>& clsig)
{
    HandleFullyConfirmedBlock(pindex);
    if (m_is_manager.GetBLSLocks() == llmq::BLSLocks::RETIRED &&
        WITH_LOCK(::cs_main, return m_chainman.ActiveChain().Contains(pindex) && llmq::GetBLSLocks(pindex, m_chainman) == llmq::BLSLocks::RETIRED)) {
        // A ChainLock holds a block that the exclusive stage follows: no chain on which a BLS
        // lock binds can become the active one any more
        if (const size_t retired{m_is_manager.RetireBLSLocks()}; retired > 0) {
            LogPrintf("NetInstantSend::%s -- the exclusive stage of p384tvrf has started for good: %d BLS InstantSend locks removed\n", __func__, retired);
        }
    }
}

void NetInstantSend::ResolveBlockConflicts(const uint256& islockHash, const instantsend::InstantSendLock& islock)
{
    auto conflicts = m_is_manager.RetrieveISConflicts(islockHash, islock);

    // Lets see if any of the conflicts was already mined into a ChainLocked block
    bool hasChainLockedConflict = false;
    for (const auto& p : conflicts) {
        const auto* pindex = p.first;
        if (m_chainlocks.HasChainLock(pindex->nHeight, pindex->GetBlockHash())) {
            hasChainLockedConflict = true;
            break;
        }
    }

    // If a conflict was mined into a ChainLocked block, then we have no other choice and must prune the ISLOCK and all
    // chained ISLOCKs that build on top of this one. The probability of this is practically zero and can only happen
    // when large parts of the masternode network are controlled by an attacker. In this case we must still find
    // consensus and its better to sacrifice individual ISLOCKs then to sacrifice whole ChainLocks.
    if (hasChainLockedConflict) {
        LogPrintf("NetInstantSend::%s -- txid=%s, islock=%s: at least one conflicted TX already got a ChainLock\n",
                  __func__, islock.txid.ToString(), islockHash.ToString());
        m_is_manager.RemoveConflictingLock(islockHash, islock);
        return;
    }

    bool hasTxForLock = m_is_manager.HasTxForLock(islockHash);

    bool activateBestChain = false;
    for (const auto& p : conflicts) {
        const auto* pindex = p.first;
        ClearConflicting(p.second);

        LogPrintf("NetInstantSend::%s -- invalidating block %s\n", __func__, pindex->GetBlockHash().ToString());

        BlockValidationState state;
        // need non-const pointer
        auto pindex2 = WITH_LOCK(::cs_main, return m_chainman.ActiveChainstate().m_blockman.LookupBlockIndex(pindex->GetBlockHash()));
        if (!m_chainman.ActiveChainstate().InvalidateBlock(state, pindex2)) {
            LogPrintf("NetInstantSend::%s -- InvalidateBlock failed: %s\n", __func__, state.ToString());
            // This should not have happened and we are in a state were it's not safe to continue anymore
            assert(false);
        }
        if (hasTxForLock) {
            activateBestChain = true;
        } else {
            LogPrintf("NetInstantSend::%s -- resetting block %s\n", __func__, pindex2->GetBlockHash().ToString());
            LOCK(::cs_main);
            m_chainman.ActiveChainstate().ResetBlockFailureFlags(pindex2);
        }
    }

    if (activateBestChain) {
        BlockValidationState state;
        if (!m_chainman.ActiveChainstate().ActivateBestChain(state)) {
            LogPrintf("NetInstantSend::%s -- ActivateBestChain failed: %s\n", __func__, state.ToString());
            // This should not have happened and we are in a state were it's not safe to continue anymore
            assert(false);
        }
    }
}

void NetInstantSend::TruncateRecoveredSigsForInputs(const instantsend::InstantSendLock& islock)
{
    auto ids = GetIdsFromLockable(islock.inputs);
    if (m_signer) {
        m_signer->ClearInputsFromQueue(ids);
    }
    for (const auto& id : ids) {
        m_sigman.TruncateRecoveredSig(LockLLMQType(islock), id);
    }
}

void NetInstantSend::HandleFullyConfirmedBlock(const CBlockIndex* pindex)
{
    if (!m_is_manager.IsInstantSendEnabled()) {
        return;
    }

    auto removeISLocks = m_is_manager.RemoveConfirmedInstantSendLocks(pindex);
    for (const auto& [islockHash, islock] : removeISLocks) {
        LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: removed islock as it got fully confirmed\n",
                 __func__, islock->txid.ToString(), islockHash.ToString());

        // And we don't need the recovered sig for the ISLOCK anymore, as the block in which it got mined is considered
        // fully confirmed now
        m_sigman.TruncateRecoveredSig(LockLLMQType(*islock), islock->GetRequestId());

        // No need to keep recovered sigs for fully confirmed IS locks, as there is no chance for conflicts
        // from now on. All inputs are spent now and can't be spend in any other TX.
        TruncateRecoveredSigsForInputs(*islock);
    }
}

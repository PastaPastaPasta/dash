// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/net_instantsend.h>

#include <bls/bls_batchverifier.h>
#include <chainlock/chainlock.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <cxxtimer.hpp>
#include <evo/cbtx.h>
#include <evo/snapshot_types.h>
#include <evo/specialtx.h>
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
#include <node/blockstorage.h>
#include <node/interface_ui.h>
#include <primitives/block.h>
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
//! How many transactions that spend the outputs of one transaction wait in the queue ahead of everything else of their kind
constexpr size_t RELOCK_PER_PARENT{4};
//! How often the work thread looks whether BLS locks are still taken (a ChainLock for a block that is not known tells nobody)
constexpr auto BLS_LOCKS_REFRESH_INTERVAL{std::chrono::seconds{1}};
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
    //! The peer on whose account each lock is verified and scored: the one that delivered it,
    //! or another that delivered it too where the first has had a certificate fail
    Uint256HashMap<NodeId> account;
    //! Locks that carry the signature of a BLS quorum which was verified
    Uint256HashSet bls_part_checked;
    //! Locks left unverified for another reason than their own: dropped without a score, and not had
    Uint256HashSet dropped;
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
        if (is_p384 && !pending.verified && data->batchVerifier.badSources.count(nodeId) != 0) {
            // A peer's first bad certificate ends its turn: nothing else is verified on its
            // account. A lock that another peer delivered as well is verified on that peer's.
            // (A lock that was verified before, and waited for its transaction or for the cut,
            // is on nobody's account any more.)
            const auto other{std::ranges::find_if(pending.also_from, [&](const NodeId id) { return data->batchVerifier.badSources.count(id) == 0; })};
            if (other == pending.also_from.end()) {
                data->dropped.emplace(hash);
                continue;
            }
            nodeId = *other;
        }
        data->account[hash] = nodeId;
        if (is_p384 && (data->p384_locked_txids.count(islock->txid) != 0 || m_is_manager.KnowsP384LockOf(islock->txid) ||
                        (!pending.verified && (m_is_manager.HasWaitingP384Lock(islock->txid) ||
                                               (!islock->HasBLSPart() && m_is_manager.IsHeldForCut(islock->txid)) ||
                                               IsUnderChainLock(islock->txid))))) {
            // Another certificate for a transaction whose lock this node holds (installed, or
            // verified and waiting for the transaction) or held until a ChainLock took its
            // place, or verified earlier in this batch, or a lock for a transaction that a
            // ChainLock holds anyway (see ProcessMessage): none is worth its verification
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
            pindex_start = is_p384 ? llmq::SelectQuorumForSigningStartBlock(active_chain, sign_height, signOffset)
                                   : BLSLockStartBlock(active_chain, sign_height, signOffset);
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
            // (A certificate that failed and has no previous active set to be an old lock of: forged)
            if (is_p384 && ban) data->batchVerifier.badSources.emplace(nodeId);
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
        if (is_p384 && islock->HasBLSPart() && !ban && m_is_manager.GetBLSLocks() != llmq::BLSLocks::RETIRED) {
            // Until the cut the lock of a P-384 quorum binds together with the BLS quorum's
            // signature for the same request. (The cheaper check first.)
            const BLSPart part{CheckBLSPart(*islock)};
            if (part == BLSPart::BAD) {
                LogPrint(BCLog::INSTANTSEND,
                         "NetInstantSend::%s -- txid=%s, islock=%s: the BLS signature it carries is not valid, "
                         "peer=%d\n",
                         __func__, islock->txid.ToString(), hash.ToString(), nodeId);
                // A forged one ends the peer's turn like a certificate that fails, and is scored once for the batch
                if (data->batchVerifier.badSources.emplace(nodeId).second) {
                    m_peer_manager->PeerMisbehaving(nodeId, OLD_ACTIVE_SET_FAILURE_MISBEHAVIOR_SCORE);
                }
                data->dropped.emplace(hash);
                continue;
            }
            if (part == BLSPart::GOOD) {
                data->bls_part_checked.emplace(hash);
            } else {
                // This node cannot judge it yet: it is behind, or has not the quorum. The
                // certificate is verified all the same and kept for the cut, where it is the
                // lock (ProcessInstantSendLock), and the lock stays wanted from its other
                // announcers: theirs is the same lock, and by the time it comes this node may
                // have the blocks to judge it.
                LogPrint(BCLog::INSTANTSEND,
                         "NetInstantSend::%s -- txid=%s, islock=%s: the BLS signature it carries cannot be judged, "
                         "peer=%d\n",
                         __func__, islock->txid.ToString(), hash.ToString(), nodeId);
            }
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

const CBlockIndex* NetInstantSend::BLSLockStartBlock(const CChain& active_chain, int sign_height, const int sign_offset) const
{
    AssertLockHeld(::cs_main);
    if (Consensus::g_p384_active_at_tip) {
        // The BLS quorum types have no quorums at a block of the exclusive stage. Until the cut
        // a node with such a tip still takes the locks that those quorums made, and it verifies
        // them from the last block that has them.
        if (const auto exclusive_height{llmq::GetP384ExclusiveHeight(active_chain.Tip(), m_chainman)};
            exclusive_height && (sign_height == -1 ? active_chain.Height() : sign_height) >= *exclusive_height) {
            sign_height = *exclusive_height - 1;
        }
    }
    return llmq::SelectQuorumForSigningStartBlock(active_chain, sign_height, sign_offset);
}

NetInstantSend::BLSPart NetInstantSend::CheckBLSPart(const instantsend::InstantSendLock& islock)
{
    if (const auto held{m_is_manager.GetInstantSendLockByTxid(islock.txid)};
        held != nullptr && !held->IsP384() && held->inputs == islock.inputs && held->cycleHash == islock.blsCycleHash &&
        held->sig.Get() == islock.sig.Get()) {
        // the lock that this node verified and holds
        return BLSPart::GOOD;
    }
    const auto& llmq_params_opt{Params().GetLLMQ(Params().GetConsensus().llmqTypeDIP0024InstantSend)};
    if (!llmq_params_opt) return BLSPart::UNKNOWN;
    const auto& llmq_params{*llmq_params_opt};
    const CBLSSignature sig{islock.sig.Get()};
    if (!sig.IsValid()) return BLSPart::BAD;
    const auto cycle_height{GetBlockHeight(m_is_manager, m_chainman.ActiveChainstate(), islock.blsCycleHash)};
    if (!cycle_height) return BLSPart::UNKNOWN;
    if (*cycle_height % llmq_params.dkgInterval != 0) return BLSPart::BAD;
    const uint256 id{islock.GetRequestId()};
    // As a lock of the BLS quorum alone is verified: against the active set of its cycle, and
    // against the one before to tell a forged signature from an old lock
    for (const int sign_offset : {0, llmq_params.dkgInterval}) {
        llmq::CQuorumCPtr quorum;
        try {
            if (llmq_params.useRotation) {
                LOCK(::cs_main);
                const CChain& active_chain{m_chainman.ActiveChain()};
                const int next_cycle_height{*cycle_height + llmq_params.dkgInterval};
                const int sign_height{next_cycle_height < active_chain.Height() ? next_cycle_height - 1 : -1};
                const CBlockIndex* const pindex_start{BLSLockStartBlock(active_chain, sign_height, sign_offset)};
                quorum = llmq::SelectQuorumForSigning(llmq_params, m_qman, id, pindex_start);
            } else {
                quorum = m_qman.GetQuorum(llmq_params.type, islock.blsCycleHash);
            }
        } catch (const evo::LocalStateError&) {
            return BLSPart::UNKNOWN;
        }
        // (no quorum to verify against says nothing about the signature)
        if (quorum == nullptr) return BLSPart::UNKNOWN;
        if (sign_offset == 0 && llmq_params.useRotation &&
            instantsend::GetCycleHash(*quorum->m_quorum_base_block_index, llmq_params.dkgInterval) != islock.blsCycleHash) {
            return BLSPart::UNKNOWN;
        }
        const uint256 sign_hash{llmq::SignHash{llmq_params.type, quorum->qc->quorumHash, id, islock.txid}.Get()};
        if (sig.VerifyInsecure(quorum->qc->quorumPublicKey, sign_hash)) {
            return sign_offset == 0 ? BLSPart::GOOD : BLSPart::UNKNOWN;
        }
        if (!llmq_params.useRotation) break;
    }
    return BLSPart::BAD;
}

Uint256HashMap<NodeId> NetInstantSend::ApplyVerificationResults(
    const Consensus::LLMQParams& llmq_params,
    bool ban,
    BatchVerificationData& data,
    const std::vector<instantsend::PendingISLockEntry>& pend)
{
    Uint256HashMap<NodeId> badISLocks;
    std::set<NodeId> penalized;
    if (Consensus::IsLLMQTypeP384(llmq_params.type) && !data.batchVerifier.badSources.empty()) {
        // nor are the ones of that peer that wait for a later batch
        m_is_manager.DropPendingP384LocksFrom(data.batchVerifier.badSources);
    }

    for (const auto& pending : pend) {
        const auto& hash = pending.islock_hash;
        const auto account{data.account.find(hash)};
        const NodeId nodeId{account != data.account.end() ? account->second : pending.node_id};
        const auto& islock = pending.islock;

        if (data.redundant.count(hash) != 0 || data.dropped.count(hash) != 0) continue;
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
                badISLocks.emplace(hash, nodeId);
            }
            continue;
        }
        if (ban && llmq_params.useRotation) {
            // A signature of the previous active set does not make the lock valid; it only spares the peer.
            continue;
        }

        const bool bls_part_checked{data.bls_part_checked.count(hash) != 0};
        const bool wanted_still{islock->HasBLSPart() && !bls_part_checked &&
                                m_is_manager.GetBLSLocks() != llmq::BLSLocks::RETIRED};
        const bool kept{ProcessInstantSendLock(nodeId, hash, islock, bls_part_checked, pending.verified)};
        if (islock->IsP384() && kept && !wanted_still) {
            // Verified and kept: now it is a lock this node has, and nobody else is asked for
            // it. Not so one that found no room, nor one whose BLS signature could not be
            // judged before the cut (see BuildVerificationBatch).
            WITH_LOCK(::cs_main, m_peer_manager->PeerForgetObjectRequest(CInv{MSG_ISDLOCK, hash}));
        }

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
        LogPrint(BCLog::INSTANTSEND,
                 "NetInstantSend -- ISDLOCK txid=%s, islock=%s: a lock of this scheme is not taken at this node's tip, "
                 "peer=%d\n",
                 islock->txid.ToString(), hash.ToString(), from);
        return;
    }
    if (islock->IsP384() && (m_is_manager.KnowsP384LockOf(islock->txid) || m_is_manager.HasWaitingP384Lock(islock->txid) ||
                             (!islock->HasBLSPart() && m_is_manager.IsHeldForCut(islock->txid)) ||
                             m_is_manager.HasPendingP384LockFrom(islock->txid, from))) {
        // Any threshold of members makes a valid certificate and a member can make any number of
        // proofs, so there are many valid locks of one transaction, and the hash of one says
        // nothing about another. They say the same thing, so what this node has is asked by
        // transaction: once it holds a lock of the transaction, or held one until a ChainLock
        // took its place, the others are not worth their verification. And one peer has one
        // lock of a transaction waiting for its verification, not one per certificate. (Not one
        // for all peers: the first to come can be forged, and then the next peer's is the lock.)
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

        const bool is_p384{islock->IsP384()};
        m_is_manager.EnqueueInstantSendLock(from, hash, std::move(islock));
        // Enqueued locks count as AlreadyHave, no need to request them from anyone anymore.
        // Not so the lock of a P-384 quorum: until it is verified its other announcers are
        // kept, and a peer that delivers it as well is noted with it. No peer's other
        // messages decide whether this node gets a lock that is valid.
        if (!is_p384) WITH_LOCK(::cs_main, m_peer_manager->PeerForgetObjectRequest(CInv{MSG_ISDLOCK, hash}));
    }
}

void NetInstantSend::Start()
{
    // can't start new thread if we have one running already
    if (workThread.joinable()) {
        assert(false);
    }

    // A masternode that went down inside the handover takes up again what it was signing for
    BLSLocksChanged(/*at_start=*/true);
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

Uint256HashMap<NodeId> NetInstantSend::ProcessPendingInstantSendLocks(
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
    // A BLS lock is not taken after the cut (llmq::BLSLocks). That holds for one that was
    // received before and is still waiting here for its verification. (One that was verified
    // before and waits for its transaction was taken.)
    {
        std::erase_if(locks_to_process, [&](const auto& pending) { return !pending.verified && !TakesLock(*pending.islock); });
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
            if (const auto bad{bad_is_locks.find(pending.islock_hash)}; bad != bad_is_locks.end()) {
                // scored on the account it was verified on
                pending.node_id = bad->second;
                pending.also_from.clear();
                still_pending.emplace_back(std::move(pending));
            }
        }
        // Now check against the previous active set, only to decide whether to ban: a lock that fails
        // here too has a forged signature, while one that passes is an altered copy of an older lock.
        // Without rotation there is no previous set: the same quorum is looked up again and may accept the lock
        ProcessPendingInstantSendLocks(llmq_params, dkgInterval, /*ban=*/true, still_pending);
    }
}

void NetInstantSend::RemoveOverriddenBLSLocks(const uint256& hash, const instantsend::InstantSendLock& islock)
{
    for (const auto& in : islock.inputs) {
        const auto other_ptr{m_is_manager.GetInstantSendLockByInput(in)};
        if (other_ptr == nullptr || other_ptr->txid == islock.txid || other_ptr->IsP384()) continue;
        LogPrintf("NetInstantSend::%s -- txid=%s, islock=%s: the BLS lock of %s on input %s gives way to the lock of the P-384 quorum\n", __func__,
                  islock.txid.ToString(), hash.ToString(), other_ptr->txid.ToString(), in.ToStringShort());
        uint256 block_hash{};
        if (const auto tx{GetTransaction(nullptr, &m_mempool, other_ptr->txid, block_hash, m_chainman.m_blockman)}) {
            // a transaction without a lock again, in the mempool or in a block
            const CBlockIndex* const mined_in{block_hash.IsNull() ? nullptr : WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(block_hash))};
            m_is_manager.AddNonLockedTx(tx, mined_in);
        }
        m_is_manager.RemoveConflictingLock(::SerializeHash(*other_ptr), *other_ptr);
    }
}

bool NetInstantSend::ProcessInstantSendLock(NodeId from, const uint256& received_hash,
                                            const instantsend::InstantSendLockPtr& received,
                                            const bool bls_part_checked, const bool taken_before)
{
    uint256 hash{received_hash};
    instantsend::InstantSendLockPtr islock{received};
    // After the cut the certificate is the lock, and that is what this node keeps and passes
    // on: a signature of a BLS quorum that nobody checks any more is not relayed
    const auto keep_the_certificate_only = [&] {
        const auto alone{std::make_shared<instantsend::InstantSendLock>(*islock)};
        alone->SetP384(tvrf::LazyCertificate{islock->p384Cert});
        islock = alone;
        hash = ::SerializeHash(*alone);
    };
    if (islock->HasBLSPart() && (!bls_part_checked || m_is_manager.GetBLSLocks() == llmq::BLSLocks::RETIRED)) {
        keep_the_certificate_only();
    }
    LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: processing islock, peer=%d\n", __func__,
             islock->txid.ToString(), hash.ToString(), from);

    if (m_signer) {
        m_signer->ClearLockFromQueue(islock);
    }
    if (!m_is_manager.PreVerifyIsLock(hash, islock, from)) return true;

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
        return true;
    }
    // we ignore failure here as we must be able to propagate the lock even if we don't have the TX locally
    const auto minedHeight = GetBlockHeight(m_is_manager, m_chainman.ActiveChainstate(), hashBlock);
    // Let's see if the TX that was locked by this islock is already mined in a ChainLocked block. If yes,
    // we can simply ignore the islock, as the ChainLock implies locking of all TXs in that chain
    if (found_transaction && minedHeight.has_value() &&
        (m_chainlocks.HasChainLock(*minedHeight, hashBlock) || (islock->IsP384() && IsUnderChainLock(islock->txid)))) {
        LogPrint(BCLog::INSTANTSEND,
                 "NetInstantSend::%s -- txlock=%s, islock=%s: dropping islock as it already got a "
                 "ChainLock in block %s, peer=%d\n",
                 __func__, islock->txid.ToString(), hash.ToString(), hashBlock.ToString(), from);
        return true;
    }
    // (the lock of the P-384 quorum that takes the place of the BLS quorum's says nothing new)
    const bool had_lock{m_is_manager.IsLocked(islock->txid)};
    const auto keep = [&] {
        if (found_transaction) {
            m_is_manager.WriteNewISLock(hash, islock, minedHeight);
        } else {
            m_is_manager.AddPendingISLock(hash, islock, from);
        }
    };
    llmq::BLSLocks mode{llmq::BLSLocks::BINDING};
    bool late{false};
    if (llmq::IsP384DeploymentPossible(m_chainman.GetConsensus()) && (islock->IsP384() || Consensus::g_p384_active_at_tip)) {
        // Whether BLS locks are still taken was looked at when the lock came from the queue, and
        // the tip or the ChainLocks may have moved while it was verified. Both are read under
        // cs_main, so the comparison and the write are one step under it: no BLS lock is
        // written after the cut, and no lock of a P-384 quorum alone before it.
        LOCK(::cs_main);
        mode = UpdateBLSLocks();
        if (!islock->IsP384() && mode == llmq::BLSLocks::RETIRED && !taken_before) {
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- txid=%s, islock=%s: a BLS lock is not taken any more, peer=%d\n",
                     __func__, islock->txid.ToString(), hash.ToString(), from);
            return true;
        }
        if (islock->IsP384() && !islock->HasBLSPart() && mode != llmq::BLSLocks::RETIRED) {
            using Held = llmq::CInstantSendManager::Held;
            Held held{m_is_manager.HoldForCut(hash, islock, from)};
            if (held == Held::NO_ROOM && found_transaction) {
                // Every lock that is kept is a valid one of a different transaction. What a peer
                // can add at will are locks of transactions that are long gone, and one of
                // those (its transaction is not in the mempool nor in a block this node can
                // look up) gives way to the lock of a transaction this node has.
                for (const uint256& txid : m_is_manager.GetHeldForCutTxids()) {
                    uint256 block_hash{};
                    if (GetTransaction(nullptr, &m_mempool, txid, block_hash, m_chainman.m_blockman) != nullptr)
                        continue;
                    m_is_manager.DropHeldForCut({txid});
                    held = m_is_manager.HoldForCut(hash, islock, from);
                    break;
                }
            }
            LogPrint(BCLog::INSTANTSEND,
                     "NetInstantSend::%s -- txid=%s, islock=%s: the lock of a P-384 quorum alone, before the cut: %s, "
                     "peer=%d\n",
                     __func__, islock->txid.ToString(), hash.ToString(),
                     held == Held::KEPT      ? "kept until then"
                     : held == Held::HAS_ONE ? "one is kept for the transaction"
                                             : "no room",
                     from);
            return held != Held::NO_ROOM;
        }
        // (the cut came while the lock was verified)
        if (islock->HasBLSPart() && mode == llmq::BLSLocks::RETIRED) keep_the_certificate_only();
        if (islock->IsP384() && mode == llmq::BLSLocks::RETIRED) RemoveOverriddenBLSLocks(hash, *islock);
        if (!islock->IsP384() && mode != llmq::BLSLocks::BINDING && found_transaction &&
            Consensus::IsLLMQTypeP384(llmq::GetInstantSendLLMQType(m_chainman.ActiveTip(), m_chainman))) {
            // Taken with the tip at the last block before the exclusive stage or above. Where
            // the node cannot hold it back from being shown, it does not take it.
            if (!m_is_manager.MarkLateBLSLock(islock->txid)) return true;
            late = true;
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
        if (!had_lock && !late) {
            LogPrint(BCLog::INSTANTSEND, "NetInstantSend::%s -- notify about lock %s for tx %s\n", __func__,
                     hash.ToString(), tx->GetHash().ToString());
            GetMainSignals().NotifyTransactionLock(tx, islock);
        }
        // From the block that names the switch, the P-384 quorum signs what the BLS quorum
        // locked, and a lock that was taken late before everything else
        if (!islock->IsP384() && mode != llmq::BLSLocks::BINDING)
            QueueRelock(*tx, late ? RelockGroup::LATE : RelockGroup::ARRIVED);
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
    return true;
}

void NetInstantSend::WorkThreadMain()
{
    auto bls_locks_looked_at{SteadyClock::now()};
    while (!workInterrupt) {
        if (const auto now{SteadyClock::now()}; now - bls_locks_looked_at >= BLS_LOCKS_REFRESH_INTERVAL) {
            bls_locks_looked_at = now;
            BLSLocksChanged();
        }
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
    if (islock == nullptr) {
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
        if (!Consensus::g_p384_active_at_tip) return false;
        LOCK(::cs_main);
        return llmq::GetP384BaseStage(m_chainman.ActiveTip(), m_chainman) >= llmq::P384Stage::SHADOW;
    }
    return islock.nVersion == instantsend::InstantSendLock::CURRENT_VERSION && m_is_manager.GetBLSLocks() != llmq::BLSLocks::RETIRED;
}

bool NetInstantSend::IsUnderChainLock(const uint256& txid)
{
    uint256 block_hash{};
    if (GetTransaction(nullptr, &m_mempool, txid, block_hash, m_chainman.m_blockman) == nullptr || block_hash.IsNull())
        return false;
    const auto height{GetBlockHeight(m_is_manager, m_chainman.ActiveChainstate(), block_hash)};
    if (!height) return false;
    if (m_chainlocks.HasChainLock(*height, block_hash)) return true;
    // A node that has restarted holds no ChainLock until the next one comes
    LOCK(::cs_main);
    const CBlockIndex* const tip{m_chainman.ActiveTip()};
    if (tip == nullptr || !Consensus::g_p384_active_at_tip) return false;
    const CBlockIndex* const in_chain{tip->GetAncestor(*height)};
    return in_chain != nullptr && in_chain->GetBlockHash() == block_hash && *height <= ChainLockHeightProvenByTip(*tip);
}

int NetInstantSend::ChainLockHeightProvenByTip(const CBlockIndex& tip)
{
    AssertLockHeld(::cs_main);
    if (m_proven_by_tip.first == tip.GetBlockHash()) return m_proven_by_tip.second;
    int height{-1};
    if (CBlock block; m_chainman.m_blockman.ReadBlockFromDisk(block, tip) && !block.vtx.empty()) {
        if (const auto cbtx{GetTxPayload<CCbTx>(*block.vtx.front(), /*assert_type=*/false)}; cbtx && tip.nHeight > 0) {
            // (an offset is relative to the parent of the block that carries it)
            const auto proven = [&](const uint32_t height_diff) {
                return height_diff < static_cast<uint32_t>(tip.nHeight) ? tip.nHeight - static_cast<int>(height_diff) - 1
                                                                        : -1;
            };
            if (cbtx->nVersion >= CCbTx::Version::CLSIG_AND_BALANCE && cbtx->bestCLSignature.Get().IsValid()) {
                height = std::max(height, proven(cbtx->bestCLHeightDiff));
            }
            if (cbtx->HasP384ChainLock()) height = std::max(height, proven(cbtx->p384BestCLHeightDiff));
        }
    }
    m_proven_by_tip = {tip.GetBlockHash(), height};
    return height;
}

llmq::BLSLocks NetInstantSend::UpdateBLSLocks(const bool at_start)
{
    AssertLockHeld(::cs_main);
    const CBlockIndex* const tip{m_chainman.ActiveTip()};
    const CBlockIndex* const last_bls_block{llmq::GetLastBLSBlock(tip, m_chainman)};
    llmq::BLSLocksView view;
    if (last_bls_block != nullptr) {
        view.cut_before = m_is_manager.HasCutAt(last_bls_block->GetBlockHash());
        if (!view.cut_before) {
            // (a running node that connects these blocks in one step waits like any other: the
            // block E - 1 among them can be seconds old)
            const bool started_past_depth{at_start && tip->nHeight >= last_bls_block->nHeight + llmq::BLS_LOCKS_CUT_DEPTH};
            view.waited = m_is_manager.WaitedSince(last_bls_block->GetBlockHash(), started_past_depth);
            view.highest_chainlock_height = m_chainlocks.GetHighestChainLockHeight();
            // A node that was not there for the ChainLock, or has restarted since, reads it
            // from its tip (only where that decides)
            if (view.waited && tip->nHeight > last_bls_block->nHeight &&
                view.highest_chainlock_height <= last_bls_block->nHeight) {
                view.highest_chainlock_height = std::max(view.highest_chainlock_height, ChainLockHeightProvenByTip(*tip));
            }
        }
    }
    const llmq::BLSLocks mode{llmq::GetBLSLocks(tip, m_chainman, view)};
    if (mode == llmq::BLSLocks::RETIRED && !view.cut_before && last_bls_block != nullptr) {
        m_is_manager.RecordCut(last_bls_block->GetBlockHash());
    }
    m_is_manager.SetBLSLocks(mode);
    return mode;
}

// Whether BLS locks are still taken follows from the tip and from the ChainLocks this node
// holds (llmq::BLSLocks). A lock that was taken binds as ever, whichever quorum made it: nothing
// here changes what a block or the mempool is held to. What follows a change:
//
// - To HANDOVER (the start of the exclusive stage is named): a masternode asks the P-384 quorum
//   to sign what holds a BLS lock, and goes on doing so for every BLS lock it takes. The lock
//   that results carries both signatures and takes the place of the BLS lock.
// - To RETIRED (the cut): BLS locks are not taken any more. The locks of a P-384 quorum alone
//   that arrived early are processed. The P-384 quorum locks alone from here: what still holds
//   a BLS lock only is signed for, and then what was sent while nothing new was locked, a
//   limited number of sessions at a time like the rest of the queue.
// - Back to BINDING (the named height was withdrawn, or a reorganisation went below the naming
//   block): nothing is signed for any more.
void NetInstantSend::BLSLocksChanged(const bool at_start)
{
    if (!llmq::IsP384DeploymentPossible(m_chainman.GetConsensus())) return;
    // (dormancy) while the deployment is not active at the tip nothing is looked at
    if (!Consensus::g_p384_active_at_tip && m_seen_bls_locks == llmq::BLSLocks::BINDING &&
        m_is_manager.GetBLSLocks() == llmq::BLSLocks::BINDING) {
        return;
    }
    uint256 naming_hash;
    llmq::BLSLocks now;
    {
        LOCK(::cs_main);
        now = UpdateBLSLocks(at_start);
        if (now != llmq::BLSLocks::BINDING) {
            const CBlockIndex* const tip{m_chainman.ActiveTip()};
            if (const auto exclusive_height{llmq::GetP384ExclusiveHeight(tip, m_chainman)}) {
                const int naming_height{*exclusive_height - std::max(1, m_chainman.GetConsensus().nP384SwitchPeriod) - 1};
                if (const CBlockIndex* const naming{tip->GetAncestor(naming_height)}) naming_hash = naming->GetBlockHash();
            }
        }
    }
    // (what follows a change waits until InstantSend is on: a change that comes while it is off,
    // or while the node rebuilds its chain, is not counted as seen)
    if (!m_is_manager.IsInstantSendEnabled()) return;
    const llmq::BLSLocks before{m_seen_bls_locks.exchange(now)};
    if (now == before) return;
    LogPrintf("NetInstantSend::%s -- BLS InstantSend locks: %s\n", __func__,
              now == llmq::BLSLocks::BINDING ? "taken" : now == llmq::BLSLocks::HANDOVER ? "taken, the P-384 quorums sign what they lock" : "not taken any more");

    if (now == llmq::BLSLocks::BINDING) {
        WITH_LOCK(m_relock_mutex, ClearRelocks());
        m_is_manager.ForgetLateBLSLocks();
        m_is_manager.ForgetHeldForCut();
        return;
    }
    if (now == llmq::BLSLocks::RETIRED) {
        const size_t released{m_is_manager.ReleaseHeldForCut()};
        const size_t dropped{m_is_manager.DropUnverifiedBLSLocks()};
        LogPrintf("NetInstantSend::%s -- the cut: %d early P-384 locks are processed, %d unverified BLS locks dropped\n", __func__, released, dropped);
    }
    if (m_signer == nullptr) return;
    WITH_LOCK(m_relock_mutex, m_relock_salt = naming_hash);
    size_t count{0};
    for (const uint256& txid : m_is_manager.GetBLSLockedTxids()) {
        uint256 block_hash{};
        const auto tx{GetTransaction(nullptr, &m_mempool, txid, block_hash, m_chainman.m_blockman)};
        if (tx == nullptr) continue;
        ++count;
        // (what this node held when it got here was locked before the naming block, or before
        // this node went down: either way it is ordered as every member orders it. A late one
        // keeps its place in front.)
        QueueRelock(*tx, m_is_manager.IsLateBLSLock(txid) ? RelockGroup::LATE : RelockGroup::BEFORE_NAMING);
    }
    size_t unlocked{0};
    if (now == llmq::BLSLocks::RETIRED) {
        for (const auto& tx : m_is_manager.GetNonLockedTxs()) {
            ++unlocked;
            QueueRelock(*tx, RelockGroup::UNLOCKED_AT_CUT);
        }
    }
    LogPrintf("NetInstantSend::%s -- %d transactions hold a BLS lock and no P-384 one, %d are without a lock\n",
              __func__, count, unlocked);
}

void NetInstantSend::ClearRelocks()
{
    AssertLockHeld(m_relock_mutex);
    m_relock_queue.clear();
    m_relock_queued.clear();
    m_relock_parents.clear();
    m_relocking.clear();
}

void NetInstantSend::EnqueueRelock(const uint256& txid, const QueuedRelock& queued)
{
    AssertLockHeld(m_relock_mutex);
    if (!m_relock_queued.emplace(txid, queued).second) return;
    m_relock_queue.emplace(queued.key, txid);
    ++m_relock_parents[queued.parent];
}

void NetInstantSend::DequeueRelock(const uint256& txid)
{
    AssertLockHeld(m_relock_mutex);
    const auto it{m_relock_queued.find(txid)};
    if (it == m_relock_queued.end()) return;
    m_relock_queue.erase(it->second.key);
    if (const auto parent{m_relock_parents.find(it->second.parent)}; parent != m_relock_parents.end() && --parent->second == 0) {
        m_relock_parents.erase(parent);
    }
    m_relock_queued.erase(it);
}

void NetInstantSend::QueueRelock(const CTransaction& tx, const RelockGroup group)
{
    if (m_signer == nullptr) return;
    const auto inputs{instantsend::GetLockInputs(tx)};
    if (inputs.empty()) return;
    const uint256 txid{tx.GetHash()};
    LOCK(m_relock_mutex);
    if (m_relocking.count(txid) != 0 || m_relock_queued.count(txid) != 0) return;
    const uint256& parent{inputs.front().hash};
    RelockKey key;
    if (group == RelockGroup::LATE) {
        // In front of everything, whatever it spends: a BLS quorum signed it, so nobody floods this place
        key = RelockKey{false, 0, group, m_relock_sequence++, txid};
    } else {
        // One sender's transactions that spend the outputs of one transaction: the first few keep
        // their place, the others wait behind everybody else's
        const auto waiting{m_relock_parents.find(parent)};
        const size_t tier{(waiting == m_relock_parents.end() ? 0 : waiting->second) / RELOCK_PER_PARENT};
        key = group == RelockGroup::ARRIVED
                  ? RelockKey{true, tier, group, m_relock_sequence++, txid}
                  : RelockKey{true, tier, group, 0, (HashWriter{} << m_relock_salt << txid).GetHash()};
    }
    EnqueueRelock(txid, QueuedRelock{.key = key, .parent = parent, .attempts = 0});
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
        const llmq::BLSLocks mode{m_is_manager.GetBLSLocks()};
        if (mode == llmq::BLSLocks::BINDING) {
            ClearRelocks();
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
                    // back to the place it had: nothing that came later is signed for before it
                    EnqueueRelock(it->first, QueuedRelock{.key = relock.key, .parent = relock.parent, .attempts = relock.attempts});
                }
                it = m_relocking.erase(it);
                continue;
            }
            sessions += relock.sessions;
            ++it;
        }
        // Each transaction opens a session per input and one for the lock at every other member,
        // and a member drops the sessions of one sender beyond its limit. During the handover
        // the P-384 InstantSend quorums sign nothing else, and most of that limit is used; after
        // the cut they sign for new transactions as well.
        const bool retired{mode == llmq::BLSLocks::RETIRED};
        const size_t most{llmq::CSigSharesManager::MaxSessionsPerPeer(*llmq_params)};
        const size_t budget{std::max<size_t>(most * (retired ? 2 : 4) / 5, 8)};
        while (!m_relock_queue.empty()) {
            const uint256 txid{m_relock_queue.begin()->second};
            const QueuedRelock queued{m_relock_queued.at(txid)};
            const auto islock{m_is_manager.GetInstantSendLockByTxid(txid)};
            uint256 block_hash{};
            const auto tx{GetTransaction(nullptr, &m_mempool, txid, block_hash, m_chainman.m_blockman)};
            if (tx == nullptr || (islock != nullptr && islock->IsP384()) || (islock == nullptr && !retired) ||
                (!block_hash.IsNull() && m_chainlocks.HasChainLock(m_is_manager.GetCachedHeight(block_hash).value_or(-1), block_hash))) {
                // locked meanwhile, gone, under a ChainLock, or without the BLS lock that it is signed for by
                DequeueRelock(txid);
                continue;
            }
            const size_t needs{instantsend::GetLockInputs(*tx).size() + 1};
            // (nothing overtakes the transaction whose turn it is. One whose BLS lock was taken
            // late does not wait for the others' sessions to end: it may use what the budget
            // leaves of a peer's limit.)
            const bool late{std::get<RelockGroup>(queued.key) == RelockGroup::LATE};
            if (sessions != 0 && sessions + needs > (late ? std::max(most, budget) : budget)) break;
            DequeueRelock(txid);
            const int attempts{queued.attempts + 1};
            m_relocking[txid] = Relock{.started = now, .sessions = needs, .attempts = attempts, .locked = std::nullopt,
                                       .key = queued.key, .parent = queued.parent};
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
            // a transaction like any other after the cut: it is asked whether it can be locked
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
    // (a ChainLock at the last block before the exclusive stage or above it is the cut)
    BLSLocksChanged();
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

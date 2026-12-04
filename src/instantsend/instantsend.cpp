// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/instantsend.h>

#include <chainparams.h>
#include <consensus/validation.h>
#include <node/blockstorage.h>
#include <spork.h>
#include <stats/client.h>
#include <util/time.h>

using node::fImporting;
using node::fReindex;

namespace llmq {
CInstantSendManager::CInstantSendManager(CSporkManager& sporkman, const util::DbWrapperParams& db_params) :
    db{db_params},
    spork_manager{sporkman}
{
    for (const uint256& txid : db.GetLateBLSLocks()) {
        WITH_LOCK(cs_late, m_late_bls_locks.insert(txid));
    }
    const auto [last_bls_block, seen]{db.GetLastBLSBlockSeen()};
    LOCK(cs_cut);
    m_cut_block = db.GetBLSLocksCut();
    m_last_bls_block = last_bls_block;
    m_last_bls_block_seen = std::chrono::seconds{seen};
}

bool CInstantSendManager::HasCutAt(const uint256& last_bls_block) const
{
    return WITH_LOCK(cs_cut, return m_cut_block == last_bls_block);
}

void CInstantSendManager::RecordCut(const uint256& last_bls_block)
{
    {
        LOCK(cs_cut);
        if (m_cut_block == last_bls_block) return;
        m_cut_block = last_bls_block;
    }
    db.WriteBLSLocksCut(last_bls_block);
}

bool CInstantSendManager::WaitedSince(const uint256& last_bls_block, const bool past_depth)
{
    const auto now{GetTime<std::chrono::seconds>()};
    std::optional<std::chrono::seconds> newly_seen;
    bool waited;
    {
        LOCK(cs_cut);
        if (m_last_bls_block != last_bls_block) {
            m_last_bls_block = last_bls_block;
            m_last_bls_block_seen = past_depth ? now - llmq::BLS_LOCKS_CUT_DELAY : now;
            newly_seen = m_last_bls_block_seen;
        } else if (m_last_bls_block_seen > now) {
            // (the clock went back: the minute is not made longer than a minute by that)
            m_last_bls_block_seen = now;
            newly_seen = now;
        }
        waited = now - m_last_bls_block_seen >= llmq::BLS_LOCKS_CUT_DELAY;
    }
    if (newly_seen) db.WriteLastBLSBlockSeen(last_bls_block, newly_seen->count());
    return waited;
}

CInstantSendManager::~CInstantSendManager() = default;

bool ShouldReportISLockTiming() { return g_stats_client->active() || LogAcceptDebug(BCLog::INSTANTSEND); }

void CInstantSendManager::EnqueueInstantSendLock(NodeId from, const uint256& hash,
                                                 std::shared_ptr<instantsend::InstantSendLock> islock)
{
    if (ShouldReportISLockTiming()) {
        auto time_diff = [&]() -> int64_t {
            LOCK(cs_timingsTxSeen);
            if (auto it = timingsTxSeen.find(islock->txid); it != timingsTxSeen.end()) {
                // This is the normal case where we received the TX before the islock
                auto diff = Ticks<std::chrono::milliseconds>(SteadyClock::now() - it->second);
                timingsTxSeen.erase(it);
                return diff;
            }
            // But if we received the islock and don't know when we got the tx, then say 0, to indicate we received the islock first.
            return 0;
        }();
        ::g_stats_client->timing("islock_ms", time_diff);
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, islock took %dms\n", __func__,
                 islock->txid.ToString(), time_diff);
    }

    LOCK(cs_pendingLocks);
    if (const auto it{pendingInstantSendLocks.find(hash)}; it != pendingInstantSendLocks.end()) {
        auto& pending{it->second};
        if (pending.node_id != from && std::ranges::find(pending.also_from, from) == pending.also_from.end()) {
            pending.also_from.push_back(from);
        }
        return;
    }
    if (pendingInstantSendLocks.size() >= MAX_PENDING_INSTANTSEND_LOCKS) {
        // Drop instead of growing the queue without bound. A peer cannot pin
        // unbounded memory with unverified islocks; honest islocks are re-relayed.
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- pending islock queue full (%d), dropping islock=%s peer=%d\n",
                 __func__, pendingInstantSendLocks.size(), hash.ToString(), from);
        return;
    }
    pendingInstantSendLocks.emplace(hash, instantsend::PendingISLockFromPeer{from, std::move(islock)});
}

void CInstantSendManager::SetFetchPendingActive(bool active)
{
    LOCK(cs_pendingLocks);
    m_fetch_pending_active = active;
}

instantsend::PendingState CInstantSendManager::FetchPendingLocks()
{
    instantsend::PendingState ret;

    LOCK(cs_pendingLocks);
    if (!m_fetch_pending_active) return ret;
    // only process a max 32 locks at a time to avoid duplicate verification of recovered signatures which have been
    // verified by CSigningManager in parallel
    const size_t maxCount = 32;
    // The keys of the removed values are temporaily stored here to avoid invalidating an iterator
    std::vector<uint256> removed;
    removed.reserve(std::min(maxCount, pendingInstantSendLocks.size()));

    for (auto& [islockHash, pending] : pendingInstantSendLocks) {
        // Check if we've reached max count
        if (ret.m_pending_is.size() >= maxCount) {
            ret.m_pending_work = true;
            break;
        }
        ret.m_pending_is.push_back(instantsend::PendingISLockEntry{std::move(pending), islockHash});
        removed.emplace_back(islockHash);
    }

    for (const auto& islockHash : removed) {
        pendingInstantSendLocks.erase(islockHash);
    }

    return ret;
}

bool CInstantSendManager::PreVerifyIsLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from) const
{
    if (db.KnownInstantSendLock(hash)) {
        return false;
    }

    if (const auto sameTxIsLock = db.GetInstantSendLockByTxid(islock->txid);
        sameTxIsLock != nullptr && (sameTxIsLock->IsP384() || !islock->IsP384())) {
        // can happen, nothing to do. (The lock of a P-384 quorum takes the place of the BLS
        // quorum's lock on the same transaction.)
        return false;
    }
    for (const auto& in : islock->inputs) {
        const auto sameOutpointIsLock = db.GetInstantSendLockByInput(in);
        if (sameOutpointIsLock != nullptr && sameOutpointIsLock->txid != islock->txid) {
            LogPrintf("CInstantSendManager::%s -- txid=%s, islock=%s: conflicting outpoint in islock. input=%s, other islock=%s, peer=%d\n", __func__,
                      islock->txid.ToString(), hash.ToString(), in.ToStringShort(), ::SerializeHash(*sameOutpointIsLock).ToString(), from);
        }
    }
    return true;
}

void CInstantSendManager::WriteNewISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock,
                                         std::optional<int> minedHeight)
{
    db.WriteNewInstantSendLock(hash, islock);
    if (minedHeight.has_value()) {
        db.WriteInstantSendLockMined(hash, *minedHeight);
    }
    if (islock->IsP384()) {
        {
            // (the lock that a late BLS lock waited for)
            LOCK(cs_late);
            if (m_late_bls_locks.erase(islock->txid) != 0) db.EraseLateBLSLocks({islock->txid});
        }
        DropHeldForCut({islock->txid});
    }
}

void CInstantSendManager::AddPendingISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from)
{
    // put it in a separate pending map and try again later
    LOCK(cs_pendingLocks);
    if (pendingNoTxInstantSendLocks.size() >= MAX_PENDING_INSTANTSEND_LOCKS) {
        // Bound this queue too: a malicious quorum could otherwise mint valid islocks
        // for transactions that never arrive, growing it without limit.
        // Honest islocks are re-relayed, so dropping under flood is not fatal.
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- no-tx pending islock queue full (%d), dropping islock=%s peer=%d\n",
                 __func__, pendingNoTxInstantSendLocks.size(), hash.ToString(), from);
        return;
    }
    if (islock->IsP384() && std::ranges::any_of(pendingNoTxInstantSendLocks, [&](const auto& entry) {
            return entry.second.islock->IsP384() && entry.second.islock->txid == islock->txid;
        })) {
        // The hash of a P-384 lock covers its certificate, and any threshold of members makes a
        // valid one: one verified lock is kept per transaction, not one per certificate.
        return;
    }
    pendingNoTxInstantSendLocks.try_emplace(hash, instantsend::PendingISLockFromPeer{from, islock});
}

bool CInstantSendManager::HasWaitingP384Lock(const uint256& txid) const
{
    LOCK(cs_pendingLocks);
    return std::ranges::any_of(pendingNoTxInstantSendLocks, [&](const auto& entry) {
        return entry.second.islock->IsP384() && entry.second.islock->txid == txid;
    });
}

CInstantSendManager::Held CInstantSendManager::HoldForCut(const uint256& hash,
                                                          const instantsend::InstantSendLockPtr& islock, const NodeId from)
{
    LOCK(cs_pendingLocks);
    if (std::ranges::any_of(m_held_for_cut, [&](const auto& entry) { return entry.second.islock->txid == islock->txid; })) {
        return Held::HAS_ONE;
    }
    if (m_held_for_cut.size() >= MAX_PENDING_INSTANTSEND_LOCKS) return Held::NO_ROOM;
    m_held_for_cut.try_emplace(hash, instantsend::PendingISLockFromPeer{.node_id = from, .islock = islock, .verified = true, .also_from = {}});
    return Held::KEPT;
}

std::vector<uint256> CInstantSendManager::GetHeldForCutTxids() const
{
    LOCK(cs_pendingLocks);
    std::vector<uint256> txids;
    txids.reserve(m_held_for_cut.size());
    for (const auto& [_, held] : m_held_for_cut)
        txids.push_back(held.islock->txid);
    return txids;
}

void CInstantSendManager::DropHeldForCut(const std::vector<uint256>& txids)
{
    LOCK(cs_pendingLocks);
    if (m_held_for_cut.empty()) return;
    for (const uint256& txid : txids) {
        std::erase_if(m_held_for_cut, [&](const auto& entry) { return entry.second.islock->txid == txid; });
    }
}

bool CInstantSendManager::KnowsP384LockOf(const uint256& txid) const
{
    return HasP384Lock(txid) || db.IsP384LockArchived(txid);
}

bool CInstantSendManager::HasPendingP384LockFrom(const uint256& txid, const NodeId from) const
{
    LOCK(cs_pendingLocks);
    return std::ranges::any_of(pendingInstantSendLocks, [&](const auto& entry) {
        const auto& pending{entry.second};
        return !pending.verified && pending.islock->IsP384() && pending.islock->txid == txid &&
               (pending.node_id == from || std::ranges::find(pending.also_from, from) != pending.also_from.end());
    });
}

bool CInstantSendManager::IsHeldForCut(const uint256& txid) const
{
    LOCK(cs_pendingLocks);
    return std::ranges::any_of(m_held_for_cut, [&](const auto& entry) { return entry.second.islock->txid == txid; });
}

size_t CInstantSendManager::ReleaseHeldForCut()
{
    LOCK(cs_pendingLocks);
    const size_t count{m_held_for_cut.size()};
    for (auto& [hash, held] : m_held_for_cut) {
        pendingInstantSendLocks.try_emplace(hash, std::move(held)).first->second.verified = true;
    }
    m_held_for_cut.clear();
    return count;
}

size_t CInstantSendManager::DropUnverifiedBLSLocks()
{
    LOCK(cs_pendingLocks);
    return std::erase_if(pendingInstantSendLocks, [](const auto& entry) { return !entry.second.verified && !entry.second.islock->IsP384(); });
}

std::vector<CTransactionRef> CInstantSendManager::GetNonLockedTxs() const
{
    LOCK(cs_nonLocked);
    std::vector<CTransactionRef> txs;
    txs.reserve(nonLockedTxs.size());
    for (const auto& [txid, info] : nonLockedTxs) {
        if (info.tx) txs.push_back(info.tx);
    }
    return txs;
}

void CInstantSendManager::TransactionIsRemoved(const CTransactionRef& tx)
{
    if (!instantsend::HasLockInputs(*tx)) {
        return;
    }

    WITH_LOCK(cs_timingsTxSeen, timingsTxSeen.erase(tx->GetHash()));
    instantsend::InstantSendLockPtr islock = GetInstantSendLockByTxid(tx->GetHash());

    if (islock == nullptr) {
        RemoveNonLockedTx(tx->GetHash(), false, /*keepMined=*/!tx->IsPlatformTransfer());
        return;
    }

    LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- transaction %s was removed from mempool\n", __func__,
             tx->GetHash().ToString());
    RemoveConflictingLock(::SerializeHash(*islock), *islock);
}

void CInstantSendManager::WriteBlockISLocks(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex)
{
    db.WriteBlockInstantSendLocks(pblock, pindex);
}

void CInstantSendManager::RemoveBlockISLocks(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex)
{
    db.RemoveBlockInstantSendLocks(pblock, pindex);
}

instantsend::InstantSendLockPtr CInstantSendManager::AttachISLockToTx(const CTransactionRef& tx)
{
    LOCK(cs_pendingLocks);
    for (auto it = pendingNoTxInstantSendLocks.begin(); it != pendingNoTxInstantSendLocks.end(); ++it) {
        if (it->second.islock->txid != tx->GetHash()) continue;

        // we received an islock earlier, let's put it back into pending and verify/lock
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, islock=%s\n", __func__,
                 tx->GetHash().ToString(), it->first.ToString());
        auto islock = it->second.islock;
        // A copy that a peer sent meanwhile may already be queued.
        pendingInstantSendLocks.try_emplace(it->first, it->second).first->second.verified = true;
        pendingNoTxInstantSendLocks.erase(it);
        return islock;
    }
    return nullptr;
}

void CInstantSendManager::AddNonLockedTx(const CTransactionRef& tx, const CBlockIndex* pindexMined)
{
    {
        LOCK(cs_nonLocked);
        auto [it, did_insert] = nonLockedTxs.emplace(tx->GetHash(), NonLockedTxInfo());
        auto& nonLockedTxInfo = it->second;
        nonLockedTxInfo.pindexMined = pindexMined;

        if (did_insert) {
            nonLockedTxInfo.tx = tx;
            for (const auto& outpoint : instantsend::GetLockInputs(*tx)) {
                nonLockedTxs[outpoint.hash].children.emplace(tx->GetHash());
                nonLockedTxsByOutpoints.emplace(outpoint, tx->GetHash());
            }
        } else if (nonLockedTxInfo.tx == nullptr || nonLockedTxInfo.tx->GetInstanceHash() != tx->GetInstanceHash()) {
            // A re-signed instance of a version 2 asset unlock shares the txid and the lock
            // inputs of the tracked one. Retries must evaluate the fresh instance, or an expired
            // one would be re-checked forever once its replacement arrives while not yet lockable.
            nonLockedTxInfo.tx = tx;
        }
    }
    AttachISLockToTx(tx);
    if (ShouldReportISLockTiming()) {
        LOCK(cs_timingsTxSeen);
        // Only insert the time the first time we see the tx, as we sometimes try to resign
        timingsTxSeen.try_emplace(tx->GetHash(), SteadyClock::now());
    }

    LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, pindexMined=%s\n", __func__,
             tx->GetHash().ToString(), pindexMined ? pindexMined->GetBlockHash().ToString() : "");
}

void CInstantSendManager::RemoveNonLockedTx(const uint256& txid, bool retryChildren, bool keepMined)
{
    LOCK(cs_nonLocked);

    auto it = nonLockedTxs.find(txid);
    if (it == nonLockedTxs.end()) {
        return;
    }
    const auto& info = it->second;
    if (keepMined && info.pindexMined) {
        return;
    }

    size_t retryChildrenCount = 0;
    if (retryChildren) {
        // TX got locked, so we can retry locking children
        LOCK(cs_pendingRetry);
        for (const auto& childTxid : info.children) {
            pendingRetryTxs.emplace(childTxid);
            retryChildrenCount++;
        }
    }
    // don't try to lock it anymore
    WITH_LOCK(cs_pendingRetry, pendingRetryTxs.erase(txid));

    if (info.tx) {
        for (const auto& outpoint : instantsend::GetLockInputs(*info.tx)) {
            if (auto jt = nonLockedTxs.find(outpoint.hash); jt != nonLockedTxs.end()) {
                jt->second.children.erase(txid);
                if (!jt->second.tx && jt->second.children.empty()) {
                    nonLockedTxs.erase(jt);
                }
            }
            if (auto kt = nonLockedTxsByOutpoints.find(outpoint);
                kt != nonLockedTxsByOutpoints.end() && kt->second == txid) {
                nonLockedTxsByOutpoints.erase(kt);
            }
        }
    }

    nonLockedTxs.erase(it);
    // A tx that is no longer tracked won't be locked, so its seen time would never be consumed
    WITH_LOCK(cs_timingsTxSeen, timingsTxSeen.erase(txid));

    LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, retryChildren=%d, retryChildrenCount=%d\n",
             __func__, txid.ToString(), retryChildren, retryChildrenCount);
}

void CInstantSendManager::RetryUnminedAssetUnlocks()
{
    LOCK2(cs_nonLocked, cs_pendingRetry);
    for (const auto& [txid, info] : nonLockedTxs) {
        if (info.tx && !info.pindexMined && info.tx->IsPlatformTransfer()) {
            pendingRetryTxs.emplace(txid);
        }
    }
}

std::vector<CTransactionRef> CInstantSendManager::PrepareTxToRetry()
{
    std::vector<CTransactionRef> txns{};

    LOCK2(cs_nonLocked, cs_pendingRetry);
    if (pendingRetryTxs.empty()) return txns;
    txns.reserve(pendingRetryTxs.size());
    for (auto it = pendingRetryTxs.begin(); it != pendingRetryTxs.end();) {
        const auto tx_it = nonLockedTxs.find(*it);
        const CTransactionRef tx = tx_it != nonLockedTxs.end() ? tx_it->second.tx : nullptr;
        if (tx) {
            txns.push_back(tx);
        }
        // Whether an asset unlock can be locked changes only with the tip, which re-queues it
        // (RetryUnminedAssetUnlocks), or with a re-signed instance, which is tried on arrival
        // (TransactionAddedToMempool). Handing it out once per trigger keeps the worker from
        // re-verifying its quorum signature and rebuilding the credit pool every iteration
        // while it stays unlockable.
        if (tx && tx->IsPlatformTransfer()) {
            it = pendingRetryTxs.erase(it);
        } else {
            ++it;
        }
    }
    return txns;
}

void CInstantSendManager::TryEmplacePendingLock(const uint256& hash, const NodeId id,
                                                const instantsend::InstantSendLockPtr& islock)
{
    if (db.KnownInstantSendLock(hash)) return;
    LOCK(cs_pendingLocks);
    if (!pendingInstantSendLocks.count(hash)) {
        pendingInstantSendLocks.emplace(hash, instantsend::PendingISLockFromPeer{id, islock});
    }
}

std::unordered_map<const CBlockIndex*, Uint256HashMap<CTransactionRef>> CInstantSendManager::RetrieveISConflicts(
    const uint256& islockHash, const instantsend::InstantSendLock& islock)
{
    // Lets first collect all non-locked TXs which conflict with the given ISLOCK
    std::unordered_map<const CBlockIndex*, Uint256HashMap<CTransactionRef>> conflicts;
    {
        LOCK(cs_nonLocked);
        for (const auto& in : islock.inputs) {
            auto it = nonLockedTxsByOutpoints.find(in);
            if (it != nonLockedTxsByOutpoints.end()) {
                auto& conflictTxid = it->second;
                if (conflictTxid == islock.txid) {
                    continue;
                }
                auto jt = nonLockedTxs.find(conflictTxid);
                if (jt == nonLockedTxs.end()) {
                    continue;
                }
                auto& info = jt->second;
                if (!info.pindexMined || !info.tx) {
                    continue;
                }
                LogPrintf("CInstantSendManager::%s -- txid=%s, islock=%s: mined TX %s with input %s and mined in block %s conflicts with islock\n", __func__,
                          islock.txid.ToString(), islockHash.ToString(), conflictTxid.ToString(), in.ToStringShort(), info.pindexMined->GetBlockHash().ToString());
                conflicts[info.pindexMined].emplace(conflictTxid, info.tx);
            }
        }
    }

    return conflicts;
}

bool CInstantSendManager::HasTxForLock(const uint256& islockHash) const
{
    LOCK(cs_pendingLocks);
    return pendingNoTxInstantSendLocks.find(islockHash) == pendingNoTxInstantSendLocks.end();
}

void CInstantSendManager::RemoveConflictingLock(const uint256& islockHash, const instantsend::InstantSendLock& islock)
{
    LogPrintf("CInstantSendManager::%s -- txid=%s, islock=%s: Removing ISLOCK and its chained children\n", __func__,
              islock.txid.ToString(), islockHash.ToString());
    const int tipHeight = GetTipHeight();

    auto removedIslocks = db.RemoveChainedInstantSendLocks(islockHash, islock, tipHeight);
    for (const auto& h : removedIslocks) {
        LogPrintf("CInstantSendManager::%s -- txid=%s, islock=%s: removed (child) ISLOCK %s\n", __func__,
                  islock.txid.ToString(), islockHash.ToString(), h.ToString());
    }
}

bool CInstantSendManager::AlreadyHave(const CInv& inv) const
{
    if (!IsInstantSendEnabled()) {
        return true;
    }

    {
        LOCK(cs_pendingLocks);
        if (const auto it{pendingInstantSendLocks.find(inv.hash)}; it != pendingInstantSendLocks.end()) {
            // A lock of a P-384 quorum that waits for its verification is not one this node
            // has: what its sender sent next to it can leave it unverified, and then the other
            // peers that announce it are the ones to ask (see DropPendingP384LocksFrom)
            return it->second.verified || !it->second.islock->IsP384();
        }
        if (pendingNoTxInstantSendLocks.count(inv.hash) != 0 || m_held_for_cut.count(inv.hash) != 0) return true;
    }
    return db.KnownInstantSendLock(inv.hash);
}

bool CInstantSendManager::GetInstantSendLockByHash(const uint256& hash, instantsend::InstantSendLock& ret) const
{
    if (!IsInstantSendEnabled()) {
        return false;
    }

    auto islock = db.GetInstantSendLockByHash(hash);
    if (!islock) {
        LOCK(cs_pendingLocks);
        // A lock that is queued for its first verification is not served: it may turn out to be invalid.
        auto it = pendingInstantSendLocks.find(hash);
        if (it != pendingInstantSendLocks.end() && it->second.verified) {
            islock = it->second.islock;
        } else {
            auto itNoTx = pendingNoTxInstantSendLocks.find(hash);
            if (itNoTx != pendingNoTxInstantSendLocks.end()) {
                islock = itNoTx->second.islock;
            } else {
                return false;
            }
        }
    }
    ret = *islock;
    return true;
}

instantsend::InstantSendLockPtr CInstantSendManager::GetInstantSendLockByTxid(const uint256& txid) const
{
    if (!IsInstantSendEnabled()) {
        return nullptr;
    }

    return db.GetInstantSendLockByTxid(txid);
}

bool CInstantSendManager::IsLocked(const uint256& txHash) const
{
    if (!IsInstantSendEnabled()) {
        return false;
    }

    if (!db.KnownInstantSendLock(db.GetInstantSendLockHashByTxid(txHash))) return false;
    return !IsLateBLSLock(txHash);
}

bool CInstantSendManager::IsLateBLSLock(const uint256& txid) const
{
    if (LOCK(cs_late); m_late_bls_locks.empty() || m_late_bls_locks.count(txid) == 0) return false;
    // (the mark goes when the lock of the P-384 quorum is written)
    return !HasP384Lock(txid);
}

bool CInstantSendManager::MarkLateBLSLock(const uint256& txid)
{
    LOCK(cs_late);
    if (m_late_bls_locks.size() >= MAX_LATE_BLS_LOCKS) {
        // (the marks of locks that are gone)
        std::vector<uint256> gone;
        std::erase_if(m_late_bls_locks, [&](const uint256& marked) {
            if (db.KnownInstantSendLock(db.GetInstantSendLockHashByTxid(marked))) return false;
            gone.push_back(marked);
            return true;
        });
        db.EraseLateBLSLocks(gone);
    }
    if (m_late_bls_locks.size() >= MAX_LATE_BLS_LOCKS) return false;
    if (m_late_bls_locks.insert(txid).second) db.WriteLateBLSLock(txid);
    return true;
}

void CInstantSendManager::ForgetHeldForCut()
{
    LOCK(cs_pendingLocks);
    m_held_for_cut.clear();
}

void CInstantSendManager::ForgetLateBLSLocks()
{
    LOCK(cs_late);
    db.EraseLateBLSLocks({m_late_bls_locks.begin(), m_late_bls_locks.end()});
    m_late_bls_locks.clear();
}

bool CInstantSendManager::HasP384Lock(const uint256& txHash) const
{
    const auto islock{db.GetInstantSendLockByTxid(txHash)};
    return islock != nullptr && islock->IsP384();
}

void CInstantSendManager::DropPendingP384LocksFrom(const std::set<NodeId>& peers)
{
    LOCK(cs_pendingLocks);
    std::erase_if(pendingInstantSendLocks, [&](auto& entry) {
        auto& pending{entry.second};
        if (pending.verified || !pending.islock->IsP384()) return false;
        std::erase_if(pending.also_from, [&](const NodeId id) { return peers.count(id) != 0; });
        if (peers.count(pending.node_id) == 0) return false;
        if (pending.also_from.empty()) return true;
        pending.node_id = pending.also_from.front();
        pending.also_from.erase(pending.also_from.begin());
        return false;
    });
}

bool CInstantSendManager::IsWaitingForTx(const uint256& txHash) const
{
    if (!IsInstantSendEnabled()) {
        return false;
    }

    LOCK(cs_pendingLocks);
    auto it = pendingNoTxInstantSendLocks.begin();
    while (it != pendingNoTxInstantSendLocks.end()) {
        if (it->second.islock->txid == txHash) {
            LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, islock=%s\n", __func__, txHash.ToString(),
                     it->first.ToString());
            return true;
        }
        ++it;
    }
    return false;
}

instantsend::InstantSendLockPtr CInstantSendManager::GetConflictingLock(const CTransaction& tx) const
{
    if (!IsInstantSendEnabled()) {
        return nullptr;
    }

    for (const auto& outpoint : instantsend::GetLockInputs(tx)) {
        auto otherIsLock = db.GetInstantSendLockByInput(outpoint);
        if (!otherIsLock) {
            continue;
        }

        if (otherIsLock->txid != tx.GetHash()) {
            return otherIsLock;
        }
    }
    return nullptr;
}

std::optional<std::pair</*islock_hash=*/uint256, /*txid=*/uint256>> CInstantSendManager::ConflictingISLockIfAny(
    const CTransaction& tx) const
{
    const auto islock = GetConflictingLock(tx);
    if (!islock) return std::nullopt;
    return std::make_pair(::SerializeHash(*islock), islock->txid);
}

void CInstantSendManager::RemoveConflictingISLocksByTx(const CTransaction& tx)
{
    for (const auto& outpoint : instantsend::GetLockInputs(tx)) {
        const auto islock = db.GetInstantSendLockByInput(outpoint);
        if (islock && islock->txid != tx.GetHash()) {
            RemoveConflictingLock(::SerializeHash(*islock), *islock);
        }
    }
}

size_t CInstantSendManager::GetInstantSendLockCount() const
{
    return db.GetInstantSendLockCount();
}

CInstantSendManager::Counts CInstantSendManager::GetCounts() const
{
    Counts ret;
    ret.m_verified = db.GetInstantSendLockCount();
    {
        LOCK(cs_pendingLocks);
        ret.m_unverified = pendingInstantSendLocks.size();
        ret.m_awaiting_tx = pendingNoTxInstantSendLocks.size();
    }
    {
        LOCK(cs_nonLocked);
        ret.m_unprotected_tx = nonLockedTxs.size();
    }
    return ret;
}

void CInstantSendManager::CacheBlockHeight(const CBlockIndex* const block_index) const
{
    LOCK(cs_height_cache);
    m_cached_block_heights.insert(block_index->GetBlockHash(), block_index->nHeight);
}

void CInstantSendManager::CacheDisconnectBlock(const CBlockIndex* pindexDisconnected)
{
    LOCK(cs_height_cache);
    m_cached_block_heights.erase(pindexDisconnected->GetBlockHash());
}

std::optional<int> CInstantSendManager::GetCachedHeight(const uint256& hash) const
{
    LOCK(cs_height_cache);

    int cached_height{0};
    if (m_cached_block_heights.get(hash, cached_height)) return cached_height;

    return std::nullopt;
}

void CInstantSendManager::CacheTipHeight(const CBlockIndex* const tip) const
{
    LOCK(cs_height_cache);
    if (tip) {
        m_cached_block_heights.insert(tip->GetBlockHash(), tip->nHeight);
        m_cached_tip_height = tip->nHeight;
    } else {
        m_cached_tip_height = -1;
    }
}

int CInstantSendManager::GetTipHeight() const
{
    // It returns the cached tip height which is updated through notification mechanism
    // If cached tip is not set by any reason, it's okay to return 0 because
    // chainstate is not fully loaded yet and tip is not set
    LOCK(cs_height_cache);
    if (m_cached_tip_height >= 0) {
        return m_cached_tip_height;
    }
    return 0;
}

bool CInstantSendManager::IsInstantSendEnabled() const
{
    return !fReindex && !fImporting && spork_manager.IsSporkActive(SPORK_2_INSTANTSEND_ENABLED);
}

Uint256HashMap<instantsend::InstantSendLockPtr> CInstantSendManager::RemoveConfirmedInstantSendLocks(const CBlockIndex* pindex)
{
    int nUntilHeight = pindex->nHeight;
    auto removeISLocks = db.RemoveConfirmedInstantSendLocks(nUntilHeight);

    db.RemoveArchivedInstantSendLocks(nUntilHeight - 100);

    // Find all previously unlocked TXs that got locked by this fully confirmed (ChainLock) block and remove them
    // from the nonLockedTxs map. Also collect all children of these TXs and mark them for retrying of IS locking.
    std::vector<uint256> toRemove;
    {
        LOCK(cs_nonLocked);
        for (const auto& p : nonLockedTxs) {
            const auto* pindexMined = p.second.pindexMined;

            if (pindexMined && pindex->GetAncestor(pindexMined->nHeight) == pindexMined) {
                toRemove.emplace_back(p.first);
            }
        }
    }
    for (const auto& txid : toRemove) {
        // This will also add children to pendingRetryTxs
        RemoveNonLockedTx(txid, true);
    }
    // (a lock kept for the cut says nothing new about a transaction under a ChainLock)
    for (const auto& [_, islock] : removeISLocks)
        toRemove.push_back(islock->txid);
    DropHeldForCut(toRemove);

    return removeISLocks;
}
} // namespace llmq

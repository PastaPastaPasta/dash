// Copyright (c) 2019-2026 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainlock/chainlock.h>

#include <algorithm>

#include <chain.h>
#include <hash.h>
#include <logging.h>
#include <spork.h>

namespace chainlock {

ChainLockSig::ChainLockSig() = default;
ChainLockSig::~ChainLockSig() = default;

ChainLockSig::ChainLockSig(int32_t nHeight, const uint256& blockHash, const CBLSSignature& sig) :
    nHeight{nHeight},
    blockHash{blockHash},
    sig{sig}
{
}

ChainLockSig::ChainLockSig(int32_t nHeight, const uint256& blockHash, const tvrf::LazyCertificate& cert) :
    nHeight{nHeight},
    blockHash{blockHash},
    m_p384_cert{std::make_shared<const tvrf::LazyCertificate>(cert)}
{
}

std::string ChainLockSig::ToString() const
{
    return strprintf("ChainLockSig(nHeight=%d, blockHash=%s%s)", nHeight, blockHash.ToString(), IsP384() ? ", p384" : "");
}

uint256 ChainLockSig::GetHash() const
{
    if (IsP384()) {
        return (HashWriter{} << std::string{"p384-clsig"} << nHeight << blockHash).GetHash();
    }
    return ::SerializeHash(*this);
}

Chainlocks::Chainlocks(const CSporkManager& sporkman) :
    m_sporks(sporkman)
{
}

bool Chainlocks::IsEnabled() const { return m_sporks.IsSporkActive(SPORK_19_CHAINLOCKS_ENABLED); }

bool Chainlocks::IsSigningEnabled() const { return m_sporks.GetSporkValue(SPORK_19_CHAINLOCKS_ENABLED) == 0; }

chainlock::ChainLockSig Chainlocks::GetBestChainLock() const
{
    LOCK(cs);
    return bestChainLock;
}

int32_t Chainlocks::GetBestChainLockHeight() const
{
    LOCK(cs);
    return bestChainLock.getHeight();
}

int32_t Chainlocks::GetHighestChainLockHeight() const
{
    LOCK(cs);
    int32_t height{std::max({bestChainLock.getHeight(), m_last_bls_chainlock.getHeight(), m_shadow_p384_chainlock.getHeight()})};
    for (const auto& [_, clsig] : m_held) height = std::max(height, clsig.getHeight());
    return height;
}

bool Chainlocks::HasChainLock(int nHeight, const uint256& blockHash) const
{
    LOCK(cs);

    if (!IsEnabled()) {
        return false;
    }

    if (bestChainLockBlockIndex == nullptr) {
        return false;
    }

    if (nHeight > bestChainLockBlockIndex->nHeight) {
        return false;
    }

    if (nHeight == bestChainLockBlockIndex->nHeight) {
        return blockHash == bestChainLockBlockIndex->GetBlockHash();
    }

    const auto* pAncestor = bestChainLockBlockIndex->GetAncestor(nHeight);
    return (pAncestor != nullptr) && pAncestor->GetBlockHash() == blockHash;
}

bool Chainlocks::HasConflictingChainLock(int nHeight, const uint256& blockHash) const
{
    LOCK(cs);

    if (!IsEnabled()) {
        return false;
    }

    if (bestChainLockBlockIndex == nullptr) {
        return false;
    }

    if (nHeight > bestChainLockBlockIndex->nHeight) {
        return false;
    }

    if (nHeight == bestChainLockBlockIndex->nHeight) {
        return blockHash != bestChainLockBlockIndex->GetBlockHash();
    }

    const auto* pAncestor = bestChainLockBlockIndex->GetAncestor(nHeight);
    assert(pAncestor);
    return pAncestor->GetBlockHash() != blockHash;
}

bool Chainlocks::CanBuildOn(const CBlockIndex& tip) const
{
    LOCK(cs);

    if (!IsEnabled() || bestChainLock.IsNull()) {
        return true;
    }

    // A new block can be neither the locked block nor one of its ancestors.
    if (bestChainLock.getHeight() > tip.nHeight) {
        return false;
    }

    const auto* pAncestor = tip.GetAncestor(bestChainLock.getHeight());
    return pAncestor != nullptr && pAncestor->GetBlockHash() == bestChainLock.getBlockHash();
}

void Chainlocks::ResetChainlock()
{
    LOCK(cs);
    bestChainLockHash = uint256{};
    bestChainLock = bestChainLockWithKnownBlock = chainlock::ChainLockSig{};
    bestChainLockBlockIndex = nullptr;
    m_shadow_p384_chainlock = m_last_bls_chainlock = m_last_bls_chainlock_with_known_block = chainlock::ChainLockSig{};
    m_shadow_p384_chainlock_index = m_last_bls_chainlock_index = nullptr;
    m_held.clear();
}

void Chainlocks::HoldChainlock(const uint256& hash, const chainlock::ChainLockSig& clsig)
{
    static constexpr size_t MAX_HELD{16};
    LOCK(cs);
    m_held.insert_or_assign(hash, clsig);
    while (m_held.size() > MAX_HELD) {
        m_held.erase(std::ranges::min_element(m_held, {}, [](const auto& entry) { return entry.second.getHeight(); }));
    }
}

bool Chainlocks::HoldsChainlockOf(const uint256& block_hash) const
{
    LOCK(cs);
    return std::ranges::any_of(m_held, [&](const auto& held) { return held.second.getBlockHash() == block_hash; });
}

std::vector<std::pair<uint256, chainlock::ChainLockSig>> Chainlocks::TakeHeldChainlocks(const uint256* block_hash)
{
    LOCK(cs);
    std::vector<std::pair<uint256, chainlock::ChainLockSig>> taken;
    for (auto it{m_held.begin()}; it != m_held.end();) {
        if (block_hash == nullptr || it->second.getBlockHash() == *block_hash) {
            taken.emplace_back(it->first, it->second);
            it = m_held.erase(it);
        } else {
            ++it;
        }
    }
    return taken;
}

bool Chainlocks::UpdateBestChainlock(const uint256& hash, const chainlock::ChainLockSig& clsig, const CBlockIndex* pindex)
{
    LOCK(cs);

    if (!clsig.IsP384() && bestChainLock.IsP384()) {
        // A BLS ChainLock from before the exclusive stage that this node learns after a P-384 one
        // (it restarted, or synced late, and reads it from a coinbase): it decides nothing any
        // more and is only kept as the last BLS ChainLock.
        if (clsig.getHeight() <= m_last_bls_chainlock.getHeight()) return false;
        // Taken only for an ancestor of the block the P-384 ChainLock is for, where it says
        // nothing that ChainLock does not. One for any other block is what somebody who can
        // forge BLS signatures would send.
        if (pindex == nullptr || pindex->nHeight != clsig.getHeight() || bestChainLockBlockIndex == nullptr ||
            bestChainLockWithKnownBlock.getBlockHash() != bestChainLock.getBlockHash() ||
            bestChainLockBlockIndex->GetAncestor(clsig.getHeight()) != pindex) {
            return false;
        }
        m_last_bls_chainlock = m_last_bls_chainlock_with_known_block = clsig;
        m_last_bls_chainlock_index = pindex;
        return false;
    }

    if (clsig.getHeight() <= bestChainLock.getHeight()) {
        // no need to process older/same CLSIGs
        return false;
    }

    if (clsig.IsP384() && !bestChainLock.IsNull() && !bestChainLock.IsP384()) {
        m_last_bls_chainlock = bestChainLock;
    }
    if (clsig.IsP384() && pindex != nullptr && pindex->nHeight == clsig.getHeight() &&
        !bestChainLockWithKnownBlock.IsNull() && !bestChainLockWithKnownBlock.IsP384()) {
        m_last_bls_chainlock_with_known_block = bestChainLockWithKnownBlock;
        m_last_bls_chainlock_index = bestChainLockBlockIndex;
    }
    bestChainLockHash = hash;
    bestChainLock = clsig;

    if (pindex) {
        if (pindex->nHeight != clsig.getHeight()) {
            // Should not happen, same as the conflict check from above.
            LogPrintf("Chainlocks::%s -- height of CLSIG (%s) does not match the specified block's height (%d)\n",
                      __func__, clsig.ToString(), pindex->nHeight);
            // Note: not relaying clsig here
            return false;
        }
        bestChainLockWithKnownBlock = clsig;
        bestChainLockBlockIndex = pindex;
    }
    // We don't know the block/header for this CLSIG yet, so bail out for now and when the
    // block/header later comes in, we will enforce the correct chain. We still relay further.
    return true;
}

std::pair<chainlock::ChainLockSig, const CBlockIndex*> Chainlocks::GetBestChainlockWithPindex() const
{
    LOCK(cs);
    return {bestChainLockWithKnownBlock, bestChainLockBlockIndex};
}

bool Chainlocks::UpdateShadowP384Chainlock(const chainlock::ChainLockSig& clsig, const CBlockIndex* pindex)
{
    LOCK(cs);
    if (!clsig.IsP384() || clsig.getHeight() <= m_shadow_p384_chainlock.getHeight()) {
        return false;
    }
    if (pindex != nullptr && pindex->nHeight != clsig.getHeight()) {
        LogPrintf("Chainlocks::%s -- height of CLSIG (%s) does not match the specified block's height (%d)\n",
                  __func__, clsig.ToString(), pindex->nHeight);
        return false;
    }
    m_shadow_p384_chainlock = clsig;
    m_shadow_p384_chainlock_index = pindex;
    return true;
}

std::pair<chainlock::ChainLockSig, const CBlockIndex*> Chainlocks::GetBestP384Chainlock() const
{
    LOCK(cs);
    if (bestChainLock.IsP384() && bestChainLock.getHeight() >= m_shadow_p384_chainlock.getHeight()) {
        return {bestChainLock, bestChainLock.getBlockHash() == bestChainLockWithKnownBlock.getBlockHash() ? bestChainLockBlockIndex : nullptr};
    }
    return {m_shadow_p384_chainlock, m_shadow_p384_chainlock_index};
}

chainlock::ChainLockSig Chainlocks::GetBestBLSChainlock() const
{
    LOCK(cs);
    return bestChainLock.IsP384() ? m_last_bls_chainlock : bestChainLock;
}

std::pair<chainlock::ChainLockSig, const CBlockIndex*> Chainlocks::GetBestBLSChainlockWithPindex() const
{
    LOCK(cs);
    if (bestChainLockWithKnownBlock.IsP384()) {
        return {m_last_bls_chainlock_with_known_block, m_last_bls_chainlock_index};
    }
    return {bestChainLockWithKnownBlock, bestChainLockBlockIndex};
}

bool Chainlocks::GetChainLockByHash(const uint256& hash, chainlock::ChainLockSig& ret) const
{
    LOCK(cs);

    if (bestChainLockHash == hash) {
        ret = bestChainLock;
        return true;
    }
    if (!m_shadow_p384_chainlock.IsNull() && m_shadow_p384_chainlock.GetHash() == hash) {
        ret = m_shadow_p384_chainlock;
        return true;
    }
    if (const auto it{m_held.find(hash)}; it != m_held.end()) {
        ret = it->second;
        return true;
    }
    // we only propagate the best one and ditch all the old ones
    return false;
}

void Chainlocks::AcceptedBlockHeader(gsl::not_null<const CBlockIndex*> pindexNew)
{
    LOCK(cs);

    if (pindexNew->GetBlockHash() == bestChainLock.getBlockHash()) {
        LogPrint(BCLog::CHAINLOCKS, "Chainlocks::%s -- block header %s came in late, updating and enforcing\n",
                 __func__, pindexNew->GetBlockHash().ToString());

        if (bestChainLock.getHeight() != pindexNew->nHeight) {
            // Should not happen, same as the conflict check from ProcessNewChainLock.
            LogPrintf("Chainlocks::%s -- height of CLSIG (%s) does not match the specified block's height (%d)\n",
                      __func__, bestChainLock.ToString(), pindexNew->nHeight);
            return;
        }

        // when EnforceBestChainLock is called later, it might end up invalidating other chains but not activating the
        // CLSIG locked chain. This happens when only the header is known but the block is still missing yet. The usual
        // block processing logic will handle this when the block arrives
        if (bestChainLock.IsP384() && !bestChainLockWithKnownBlock.IsNull() && !bestChainLockWithKnownBlock.IsP384()) {
            m_last_bls_chainlock_with_known_block = bestChainLockWithKnownBlock;
            m_last_bls_chainlock_index = bestChainLockBlockIndex;
        }
        bestChainLockWithKnownBlock = bestChainLock;
        bestChainLockBlockIndex = pindexNew;
    }
    if (pindexNew->GetBlockHash() == m_shadow_p384_chainlock.getBlockHash() &&
        pindexNew->nHeight == m_shadow_p384_chainlock.getHeight()) {
        m_shadow_p384_chainlock_index = pindexNew;
    }
}
} // namespace chainlock

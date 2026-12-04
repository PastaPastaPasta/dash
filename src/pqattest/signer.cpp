// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/signer.h>

#include <active/masternode.h>
#include <chain.h>
#include <evo/deterministicmns.h>
#include <logging.h>
#include <msg_result.h>
#include <node/blockstorage.h>
#include <pqattest/keystore.h>
#include <pqattest/manager.h>
#include <tinyformat.h>
#include <util/time.h>
#include <validation.h>

#include <algorithm>
#include <optional>

namespace pqattest {

std::optional<int> Signer::RestartFloor(const CBlockIndex& tip, std::string& why_not) const
{
    // Anything a key signed before this process started may be missing from its journal (a
    // restored backup). Whatever it was, it was the tip of this node's chain when it was signed:
    // a block this node had connected. The floor has to lie above every such block.
    //
    // Those that are in the block index are known exactly: every block that was ever connected
    // here, on whatever branch, and a branch with less work can be the longer one. Those that
    // are not, because the block index was restored with the journal, were connected while this
    // node followed the network, so they lie at most a little above the height the network has
    // reached now. That is the tip once this node has caught up, and a tip is taken for that
    // only if its block is recent. A block index that is hours behind says nothing about what
    // the key signed since, and a node that has just been started on one may believe itself
    // synchronised before its peers have told it otherwise.
    const Consensus::Params& params{m_chainman.GetConsensus()};
    const int cycle{params.pqcl.chainlocks.cycleLength};
    const int64_t fresh_for{std::max<int64_t>(2, cycle / 4) * params.nPowTargetSpacing};
    if (tip.GetBlockTime() < GetTime() - fresh_for) {
        why_not = "waiting for a recent block before attesting after a restart";
        return std::nullopt;
    }

    // A recent tip is what this node has, not what the network has: the block's time is its
    // miner's word, and a node that was put back on old data hears of the chain from whoever
    // it talks to first. So peers must say the same, and peers this node chose: at least
    // m_floor_peers of its outbound peers have announced, as their best block, this tip or one
    // of the few blocks below it. (Not the tip alone: a peer that was sent a block by this
    // node does not announce it back.) A peer whose best block lies above the tip says that
    // this node is behind, and one on another branch says nothing for this one.
    //
    // The floor then lies above what those peers have, by a cycle. If they are honest, that
    // is above everything the network had, and so above everything this key attested.
    if (m_floor_peers > 0) {
        const int depth{std::max(2, cycle / 2)};
        const int peers{m_peer_count ? m_peer_count(tip, depth) : 0};
        if (peers < m_floor_peers) {
            why_not = strprintf("waiting for %d outbound peers to announce this node's tip before attesting after a "
                                "restart (%d have; -pqclfloorpeers)",
                                m_floor_peers, peers);
            return std::nullopt;
        }
    }

    // Headers of blocks this node never connected are blocks it never attested. They count
    // only as a sign that the network is ahead of the tip, and only as far as a cycle: what a
    // peer chooses to send must not decide for how long a restarted member is silent.
    LOCK(::cs_main);
    int connected{tip.nHeight};
    int header{tip.nHeight};
    for (const auto& [_, index] : m_chainman.m_blockman.m_block_index) {
        header = std::max(header, index.nHeight);
        // Whether it is on the active chain or was declared invalid since does not matter
        if ((index.nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_SCRIPTS) connected = std::max(connected, index.nHeight);
    }
    return 1 + cycle + std::max(connected, std::min(header, tip.nHeight + cycle));
}

bool Signer::Heartbeat()
{
    const Consensus::Params& params{m_chainman.GetConsensus()};
    const std::chrono::seconds cycle_time{int64_t{params.pqcl.chainlocks.cycleLength} * params.nPowTargetSpacing};
    const auto now{GetTime<std::chrono::seconds>()};
    // The floors are given up before another thread can take this look for its own and find
    // no gap: under the lock that guards the look
    LOCK(m_mutex);
    const std::chrono::seconds gap{m_last_look ? now - *m_last_look : std::chrono::seconds{0}};
    m_last_look = now;
    if (gap <= cycle_time) return false;
    const auto keys{m_keystore.All()};
    if (keys.empty()) return false;
    // A journal says what this process attested. If this process is a snapshot of an earlier
    // one that ran on, the journal it has in memory and on disk is the snapshot's, and so is
    // every floor. Nothing in the process shows that, except the clock when it is put right.
    LogPrintf("pqattest::Signer::%s -- the clock moved %d seconds between two looks %d seconds apart at most: this "
              "node was not running, or its clock was set. No key attests until it has a new floor.\n",
              __func__, gap.count(), HEARTBEAT_INTERVAL.count());
    for (const auto& key : keys) {
        key->ForgetFloor();
    }
    return true;
}

void Signer::Attest(const CBlockIndex& tip)
{
    Heartbeat();
    const auto status = [&](const std::string& what) {
        LOCK(m_mutex);
        if (m_last_status != what)
            LogPrint(BCLog::PQCL, "pqattest::Signer::Attest -- height %d: %s\n", tip.nHeight, what);
        m_last_status = what;
        m_status_height = tip.nHeight;
    };
    {
        LOCK(m_mutex);
        if (m_last_height == tip.nHeight && m_last_hash == tip.GetBlockHash()) return;
    }
    const QuorumCPtr quorum{m_manager.GetQuorumForBlock(&tip)};
    if (!quorum) return status("quorum cannot be computed");
    if (!quorum->IsValid()) return status("no quorum in this cycle: too few eligible masternodes");

    // The seat belongs to whoever holds the registered key. What the masternode list says about
    // this node as a masternode (banned, revoked, another operator key, gone) is decided by keys
    // the attestation key does not answer to, so it is not asked.
    bool member{false};
    bool attested{false};
    std::string outcome;
    for (const QuorumMember& seat : quorum->members) {
        const CAttestationKey& registered{*seat.key};
        const auto key{m_keystore.Get(registered.GetId())};
        if (!key) continue;
        member = true;
        if (!key->Floor()) {
            std::string why_not;
            const std::optional<int> floor{RestartFloor(tip, why_not)};
            if (!floor) {
                if (!attested) outcome = "not signed: " + why_not;
                continue;
            }
            key->SetFloor(*floor);
            LogPrintf("pqattest::Signer::%s -- key %s: attesting new heights from %d on\n", __func__,
                      registered.GetId().ToString(), *floor);
        }

        CAttestation attestation;
        attestation.nHeight = tip.nHeight;
        attestation.blockHash = tip.GetBlockHash();
        attestation.proTxHash = seat.dmn->proTxHash;
        attestation.scheme = registered.SchemeByte();
        const SignError error{
            m_keystore.SignAttestation(*key, registered, tip.nHeight, tip.GetBlockHash(), attestation.vchSig)};
        if (error != SignError::OK) {
            if (!attested) outcome = strprintf("not signed: %s", SignErrorString(error));
            continue;
        }
        attested = true;
        outcome = "attested";
        MessageProcessingResult result{m_manager.ProcessAttestation(/*from=*/-1, attestation)};
        if (m_relay) m_relay(std::move(result));
    }
    if (!member) {
        const uint256 pro_tx_hash{m_nodeman.GetProTxHash()};
        const int seat{pro_tx_hash.IsNull() ? -1 : quorum->MemberIndex(pro_tx_hash)};
        return status(seat < 0 ? "no key of this node is in this cycle's quorum"
                               : strprintf("member of the quorum, but key %s is not in this node's keystore",
                                           quorum->members[seat].key->GetId().ToString()));
    }
    if (attested) {
        LOCK(m_mutex);
        m_last_height = tip.nHeight;
        m_last_hash = tip.GetBlockHash();
    }
    status(outcome);
}

int Signer::StatusHeight()
{
    LOCK(m_mutex);
    return m_status_height;
}

std::string Signer::LastStatus()
{
    LOCK(m_mutex);
    return m_last_status;
}

} // namespace pqattest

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
#include <pqattest/deployment.h>
#include <pqattest/keystore.h>
#include <pqattest/manager.h>
#include <tinyformat.h>
#include <util/time.h>
#include <validation.h>

#include <algorithm>
#include <optional>

namespace pqattest {

std::chrono::seconds Signer::ClockTolerance() const
{
    // Two block intervals: five minutes where a block takes two and a half. A process whose
    // clock is behind by less, and was not set since, attested at most two heights that it
    // does not remember. (A clock that is stepped right when a snapshot is resumed shows
    // nothing here: that is Heartbeat()'s first rule, for a snapshot older than a cycle.)
    return std::chrono::seconds{2 * m_chainman.GetConsensus().nPowTargetSpacing};
}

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
    const int depth{std::max(2, cycle / 2)};
    const PeerWitness witness{m_floor_peers > 0 && m_witness ? m_witness(&tip, depth, SteadyClock::time_point{})
                                                             : PeerWitness{}};
    // The window is a quarter of a cycle because the floor is one cycle above the tip: a tip
    // that may be this old leaves three quarters of the cycle for what the network did since.
    const int64_t fresh_for{std::max<int64_t>(2, cycle / 4) * params.nPowTargetSpacing};
    if (tip.GetBlockTime() < GetTime() - fresh_for) {
        why_not = "waiting for a recent block before attesting after a restart";
        // A clock that runs fast makes every tip look old. Say so: nothing else will.
        if (witness.clock_offset && *witness.clock_offset < -std::chrono::seconds{60}) {
            why_not += strprintf(" (this node's clock is %d seconds ahead of its outbound peers' clocks: a block "
                                 "looks older to it than it is)",
                                 -witness.clock_offset->count());
        }
        return std::nullopt;
    }

    // A recent tip is what this node has, not what the network has: the block's time is its
    // miner's word, and a node that was put back on old data hears of the chain from whoever
    // it talks to first. So peers must say the same, and peers this node chose: at least
    // m_floor_peers of its outbound peers that are heard from have announced, as their best
    // block, this tip or one of the few blocks below it. (Not the tip alone: a peer that was
    // sent a block by this node does not announce it back.) A peer whose best block lies above
    // the tip says that this node is behind, and one on another branch says nothing for this
    // one.
    //
    // The floor then lies above what those peers have, by a cycle. If they are honest, that
    // is above everything the network had, and so above everything this key attested.
    if (m_floor_peers > 0 && witness.at_tip < m_floor_peers) {
        why_not = strprintf("waiting for %d outbound peers to announce this node's tip before attesting after a "
                            "restart (%d have; -pqclfloorpeers)",
                            m_floor_peers, witness.at_tip);
        return std::nullopt;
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

ClockVerdict JudgeClock(const ClockLook& look, std::chrono::seconds cycle_time, std::chrono::seconds tolerance,
                        std::chrono::seconds& allowed)
{
    ClockVerdict verdict{ClockVerdict::KEEP};
    if (look.gap > cycle_time) {
        verdict = ClockVerdict::GAP;
    } else if (!look.witnessed) {
        return ClockVerdict::HOLD;
    } else if (look.unwitnessed > cycle_time) {
        verdict = ClockVerdict::UNWITNESSED;
    } else if (look.behind && *look.behind > allowed + tolerance) {
        verdict = ClockVerdict::BEHIND;
    }
    if (look.behind) {
        // Floors that are given up are given up for all the peers say now. Otherwise the
        // allowance only shrinks: a clock that is put right is expected to stay right. It
        // shrinks below nothing for a clock that runs ahead, or a snapshot would have to be
        // older by as much as the clock is fast before it showed.
        allowed = verdict == ClockVerdict::KEEP ? std::min(allowed, look.behind_upper.value_or(*look.behind))
                                                : *look.behind;
    }
    return verdict;
}

bool Signer::Heartbeat()
{
    const Consensus::Params& params{m_chainman.GetConsensus()};
    const std::chrono::seconds cycle_time{int64_t{params.pqcl.chainlocks.cycleLength} * params.nPowTargetSpacing};
    const auto keys{m_keystore.All()};
    // A node on which the deployment is not in force attests nothing, and asks no peer
    const auto in_force = [&] {
        if (!CanActivate(params)) return false;
        const CBlockIndex* const tip{WITH_LOCK(::cs_main, return m_chainman.ActiveChain().Tip())};
        return tip != nullptr && GetStages(tip, m_chainman).Active(tip->nHeight + 1);
    };
    // Asked before the lock is taken: the answer comes from the peer manager's own locks
    const bool ask_peers{!keys.empty() && m_floor_peers > 0 && m_witness && in_force()};
    if (ask_peers && m_ping_peers) m_ping_peers();
    const PeerWitness witness{
        ask_peers ? m_witness(nullptr, 0, WITH_LOCK(m_mutex, return m_offset_judged)) : PeerWitness{}};
    const auto now{GetTime<std::chrono::seconds>()};
    // The floors are given up before another thread can take this look for its own and find
    // nothing: under the lock that guards the look
    LOCK(m_mutex);
    const std::chrono::seconds gap{m_last_look ? now - *m_last_look : std::chrono::seconds{0}};
    m_last_look = now;
    m_witness_hold.clear();
    m_last_witness = witness;
    if (keys.empty()) return false;
    ClockLook look;
    look.gap = gap;
    look.witnessed = !ask_peers || witness.live >= m_floor_peers;
    if (look.witnessed) {
        if (m_last_witnessed) look.unwitnessed = now - *m_last_witnessed;
        m_last_witnessed = now;
    }
    if (ask_peers && witness.fresh >= m_floor_peers) {
        look.behind = witness.fresh_clock_offset;
        look.behind_upper = witness.fresh_clock_offset_upper;
    }

    // A journal says what this process attested. If this process is a snapshot of an earlier
    // one that ran on, the journal it has in memory and on disk is the snapshot's, and so is
    // every floor. Nothing in the process shows that: its clocks, the one that can be set and
    // the one that cannot, are the snapshot's too. Its own clock tells only if it is stepped
    // forward when the snapshot is resumed; a clock that is slewed never shows a gap. What
    // tells then is outside the machine: the peers this node chose are not the snapshot's.
    std::string why;
    switch (JudgeClock(look, cycle_time, ClockTolerance(), m_offset_allowed)) {
    case ClockVerdict::KEEP:
        return false;
    case ClockVerdict::HOLD:
        // No witness. That is no reason to forget a floor yet, and none to trust it: see Attest
        m_witness_hold = strprintf("waiting for %d outbound peers that answer before attesting a new height (%d do; "
                                   "-pqclfloorpeers)",
                                   m_floor_peers, witness.live);
        return false;
    case ClockVerdict::GAP:
        why = strprintf("the clock moved forward %d seconds between two looks %d seconds apart at most: this node "
                        "was not running, or its clock was set",
                        gap.count(), HEARTBEAT_INTERVAL.count());
        break;
    case ClockVerdict::UNWITNESSED:
        why = strprintf("the clock moved forward %d seconds while fewer than %d outbound peers answered: for that "
                        "time nothing but this node's own clock says that it was running",
                        look.unwitnessed.count(), m_floor_peers);
        break;
    case ClockVerdict::BEHIND:
        why = strprintf("this node's clock is %d seconds behind the clocks of the outbound peers it has connected "
                        "to (median of %d): it may have been resumed from a snapshot",
                        look.behind->count(), witness.fresh);
        // Under a mock time a peer's clock is read once, at the handshake: the peers that
        // were connected to before this have had their say
        m_offset_judged = SteadyClock::now();
        break;
    }
    bool had_floor{false};
    for (const auto& key : keys) {
        had_floor |= key->Floor().has_value();
        key->ForgetFloor();
    }
    if (had_floor) {
        LogPrintf("pqattest::Signer::%s -- %s. No key attests a new height until it has a new floor.\n", __func__, why);
    }
    return had_floor;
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
    // What Heartbeat() found a moment ago: without a witness outside this process a height is
    // attested only if the journal has it already
    const std::string witness_hold{WITH_LOCK(m_mutex, return m_witness_hold)};
    for (const QuorumMember& seat : quorum->members) {
        const CAttestationKey& registered{*seat.key};
        const auto key{m_keystore.Get(registered.GetId())};
        if (!key) continue;
        member = true;
        if (!key->Floor()) {
            std::string why_not;
            const std::optional<int> floor{RestartFloor(tip, why_not)};
            if (!floor || !witness_hold.empty()) {
                if (!attested) outcome = "not signed: " + (floor ? witness_hold : why_not);
                continue;
            }
            key->SetFloor(*floor);
            LogPrintf("pqattest::Signer::%s -- key %s: attesting new heights from %d on\n", __func__,
                      registered.GetId().ToString(), *floor);
        }

        if (!witness_hold.empty() && !key->AttestedMessage(tip.nHeight)) {
            if (!attested) outcome = "not signed: " + witness_hold;
            continue;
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

PeerWitness Signer::LastWitness()
{
    LOCK(m_mutex);
    return m_last_witness;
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

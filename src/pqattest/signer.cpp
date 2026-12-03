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

std::optional<int> Signer::RestartFloor(const CBlockIndex& tip) const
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
    if (tip.GetBlockTime() < GetTime() - fresh_for) return std::nullopt;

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

void Signer::Attest(const CBlockIndex& tip)
{
    const auto status = [&](const std::string& what) {
        LOCK(m_mutex);
        if (m_last_status != what)
            LogPrint(BCLog::PQCL, "pqattest::Signer::Attest -- height %d: %s\n", tip.nHeight, what);
        m_last_status = what;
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
            const std::optional<int> floor{RestartFloor(tip)};
            if (!floor) {
                if (!attested) outcome = "not signed: waiting for a recent block before attesting after a restart";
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

std::string Signer::LastStatus()
{
    LOCK(m_mutex);
    return m_last_status;
}

} // namespace pqattest

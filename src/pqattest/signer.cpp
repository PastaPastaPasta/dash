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
#include <validation.h>

namespace pqattest {

int Signer::RestartFloor(const CBlockIndex& tip) const
{
    // Anything a key signed before this process started may be missing from its journal (a
    // restored backup), and whatever it was, it was a block this node knew. The best header is
    // not the highest: a branch with less work can be longer, and a key that attested its tip
    // would attest that height again on the other branch. Hence every header in the index, and
    // a cycle on top for the headers a peer has not sent yet.
    LOCK(::cs_main);
    int highest{tip.nHeight};
    for (const auto& [_, index] : m_chainman.m_blockman.m_block_index) {
        highest = std::max(highest, index.nHeight);
    }
    return highest + 1 + m_chainman.GetConsensus().pqcl.chainlocks.cycleLength;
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
            const int floor{RestartFloor(tip)};
            key->SetFloor(floor);
            LogPrintf("pqattest::Signer::%s -- key %s: attesting new heights from %d on\n", __func__,
                      registered.GetId().ToString(), floor);
        }

        CAttestation attestation;
        attestation.nHeight = tip.nHeight;
        attestation.blockHash = tip.GetBlockHash();
        attestation.proTxHash = seat.dmn->proTxHash;
        attestation.scheme = registered.SchemeByte();
        const SignError error{m_keystore.SignAttestation(*key, registered, ChainId(m_chainman.GetConsensus()),
                                                         tip.nHeight, tip.GetBlockHash(), attestation.vchSig)};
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

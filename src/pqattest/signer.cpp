// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/signer.h>

#include <active/masternode.h>
#include <chain.h>
#include <logging.h>
#include <msg_result.h>
#include <pqattest/keystore.h>
#include <pqattest/manager.h>
#include <tinyformat.h>
#include <validation.h>

namespace pqattest {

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
    const uint256 pro_tx_hash{m_nodeman.GetProTxHash()};
    if (pro_tx_hash.IsNull()) return status("masternode is not registered");

    const QuorumCPtr quorum{m_manager.GetQuorumForBlock(&tip)};
    if (!quorum) return status("quorum cannot be computed");
    if (!quorum->IsValid()) return status("no quorum in this cycle: too few eligible masternodes");
    const int member{quorum->MemberIndex(pro_tx_hash)};
    if (member < 0) return status("not a member of this cycle's quorum");

    const CAttestationKey& registered{*quorum->members[member].key};
    const auto key{m_keystore.Get(registered.GetId())};
    if (!key) {
        return status(strprintf("member of the quorum, but key %s is not in this node's keystore",
                                registered.GetId().ToString()));
    }
    if (!key->Floor()) {
        // First use of this key since the process started. Anything this key signed before may
        // be missing from its journal (a restored backup), and whatever it was, it was at or
        // below the best block known now. Start above that.
        const int best_known{WITH_LOCK(::cs_main, return m_chainman.m_best_header ? m_chainman.m_best_header->nHeight : 0)};
        const int floor{std::max(best_known, tip.nHeight) + 1};
        key->SetFloor(floor);
        LogPrintf("pqattest::Signer::%s -- key %s: attesting new heights from %d on\n", __func__,
                  registered.GetId().ToString(), floor);
    }

    CAttestation attestation;
    attestation.nHeight = tip.nHeight;
    attestation.blockHash = tip.GetBlockHash();
    attestation.proTxHash = pro_tx_hash;
    attestation.scheme = registered.SchemeByte();
    const SignError error{key->SignAttestation(registered, ChainId(m_chainman.GetConsensus()), tip.nHeight,
                                               tip.GetBlockHash(), attestation.vchSig)};
    if (error != SignError::OK) return status(strprintf("not signed: %s", SignErrorString(error)));

    {
        LOCK(m_mutex);
        m_last_height = tip.nHeight;
        m_last_hash = tip.GetBlockHash();
    }
    status("attested");
    MessageProcessingResult result{m_manager.ProcessAttestation(/*from=*/-1, attestation)};
    if (m_relay) m_relay(std::move(result));
}

std::string Signer::LastStatus()
{
    LOCK(m_mutex);
    return m_last_status;
}

} // namespace pqattest

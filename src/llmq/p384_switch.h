// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_P384_SWITCH_H
#define BITCOIN_LLMQ_P384_SWITCH_H

#include <llmq/params.h>

#include <optional>
#include <vector>

class CBlockIndex;
class CDeterministicMNList;
class CEvoDB;
namespace Consensus {
struct Params;
} // namespace Consensus

/**
 * The checks by which the chain decides when the exclusive stage of the P-384 deployment
 * starts. What was decided is read with llmq::GetP384ExclusiveHeight (llmq/p384_stage.h).
 */
namespace llmq {
class CQuorumBlockProcessor;

/** What a check for the start of the exclusive stage finds in the chain state after `pindex`. */
struct P384SwitchCheck {
    struct Quorums {
        Consensus::LLMQType type;
        int mined;
        int needed;
    };
    int valid_masternodes{0};
    int keyed_masternodes{0};
    std::vector<Quorums> quorums;
    bool passed{false};
};

/**
 * Evaluate the rule for the start of the exclusive stage on the chain state after `pindex`, whose
 * masternode list is `mn_list`: nP384SwitchKeyPercent of the valid masternodes hold a registered
 * P-384 operator key, and (fP384SwitchNeedsQuorums) every P-384 quorum type has its full set of
 * mined quorums.
 */
P384SwitchCheck EvaluateP384Switch(const CDeterministicMNList& mn_list, const CBlockIndex* pindex,
                                   const CQuorumBlockProcessor& quorum_block_processor, const Consensus::Params& params);

/**
 * Called when `pindex` is connected, after its masternode list and its commitments are stored.
 * If the chain is checked after this block, the outcome is recorded with the chain state: the
 * decision of an earlier check if one passed, else the evaluation of this one.
 */
void RecordP384SwitchCheck(const CBlockIndex* pindex, const CDeterministicMNList& mn_list,
                           const CQuorumBlockProcessor& quorum_block_processor, CEvoDB& evodb,
                           const Consensus::Params& params, std::optional<int> activation_height);

} // namespace llmq

#endif // BITCOIN_LLMQ_P384_SWITCH_H

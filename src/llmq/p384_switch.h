// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_P384_SWITCH_H
#define BITCOIN_LLMQ_P384_SWITCH_H

#include <llmq/params.h>
#include <uint256.h>

#include <optional>
#include <vector>

class CBlockIndex;
class CDeterministicMNList;
class CEvoDB;
class ChainstateManager;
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
        //! How many of the quorums that would sign are recent enough
        int mined;
        int needed;
        //! Whether the newest DKG cycle that is over produced a quorum (for every index of a rotated type)
        bool newest_cycle;
    };
    int valid_masternodes{0};
    int keyed_masternodes{0};
    bool v24_active{false};
    std::vector<Quorums> quorums;
    bool passed{false};
};

/**
 * Evaluate the rule for the start of the exclusive stage on the chain state after `pindex`, whose
 * masternode list is `mn_list`:
 *  - v24 is active for `pindex` itself (`v24_active`): the asset unlock form that a P-384 quorum
 *    can sign exists only from v24;
 *  - nP384SwitchKeyPercent of the valid masternodes hold a registered P-384 operator key;
 *  - (fP384SwitchNeedsQuorums) every P-384 quorum type has its full set of mined quorums, and
 *    they are recent: a rotated type has a quorum of every index from the newest DKG cycle whose
 *    mining window is over; another type has a quorum from that cycle, and its
 *    `signingActiveQuorumCount` newest quorums are all from the last twice as many cycles.
 */
P384SwitchCheck EvaluateP384Switch(const CDeterministicMNList& mn_list, const CBlockIndex* pindex,
                                   const CQuorumBlockProcessor& quorum_block_processor, const Consensus::Params& params,
                                   bool v24_active);

/**
 * Called when `pindex` is connected, after its masternode list and its commitments are stored.
 * If the chain is checked after this block, the outcome is recorded with the chain state under
 * the rule id of this block (see P384SwitchRuleId and ReadP384SwitchDecision), and the record of
 * the check before is read under the id of its block: a final height is carried on; a
 * height that the check before named for the next block stands if this check passes too, and is
 * withdrawn otherwise; with no height named, a check that passes names
 * `pindex->nHeight + 1 + nP384SwitchPeriod`.
 * @throws P384SwitchRecordError if the record of the check before is not available.
 */
void RecordP384SwitchCheck(const CBlockIndex* pindex, const CDeterministicMNList& mn_list,
                           const CQuorumBlockProcessor& quorum_block_processor, CEvoDB& evodb,
                           const Consensus::Params& params, const ChainstateManager& chainman,
                           std::optional<int> activation_height, bool v24_active);

} // namespace llmq

#endif // BITCOIN_LLMQ_P384_SWITCH_H

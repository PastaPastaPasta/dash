// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/p384_switch.h>

#include <chain.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <evo/deterministicmns.h>
#include <llmq/blockprocessor.h>
#include <llmq/p384_stage.h>
#include <logging.h>
#include <tinyformat.h>

#include <algorithm>
#include <optional>

namespace llmq {

P384SwitchCheck EvaluateP384Switch(const CDeterministicMNList& mn_list, const CBlockIndex* pindex,
                                   const CQuorumBlockProcessor& quorum_block_processor, const Consensus::Params& params,
                                   bool v24_active)
{
    P384SwitchCheck check;
    check.v24_active = v24_active;
    mn_list.ForEachMN(/*onlyValid=*/true, [&](const CDeterministicMN& dmn) {
        ++check.valid_masternodes;
        if (!dmn.pdmnState->pubKeyOperatorP384.IsNull()) ++check.keyed_masternodes;
    });
    check.passed = v24_active &&
                   int64_t{check.keyed_masternodes} * 100 >= int64_t{check.valid_masternodes} * params.nP384SwitchKeyPercent;

    for (const auto type : {params.llmqTypeChainLocksP384, params.llmqTypeInstantSendP384, params.llmqTypePlatformP384,
                            params.llmqTypeMnhfP384}) {
        const auto llmq_params{type == Consensus::LLMQType::LLMQ_NONE ? std::nullopt : Params().GetLLMQ(type)};
        if (!llmq_params) continue;
        if (std::ranges::any_of(check.quorums, [&](const auto& seen) { return seen.type == type; })) continue;
        // The newest DKG cycle whose mining window is over once `pindex` is connected. The last
        // block of the window is part of it.
        const int cycle_base{pindex->nHeight - pindex->nHeight % llmq_params->dkgInterval};
        const int complete_base{pindex->nHeight >= cycle_base + llmq_params->dkgMiningWindowEnd ? cycle_base : cycle_base - llmq_params->dkgInterval};
        const int needed{llmq_params->signingActiveQuorumCount};
        size_t mined{0};
        bool newest_cycle{false};
        if (llmq_params->useRotation) {
            // A request is signed by the quorum of the index its id selects, and an index whose last
            // DKG failed may have no working quorum. So every index must have a quorum from the
            // newest cycle that is over (or from a newer one).
            const auto newest_per_index{quorum_block_processor.GetLastMinedCommitmentsPerQuorumIndexUntilBlock(type, pindex, 0)};
            mined = std::ranges::count_if(newest_per_index, [&](const CBlockIndex* base) { return base->nHeight >= complete_base; });
            newest_cycle = static_cast<int>(mined) >= needed;
        } else {
            // The quorums that would sign are the newest `needed` ones. Quorums of a time when
            // DKGs still worked say nothing about now: the newest cycle that is over must have
            // produced one, and none of them may be older than twice as many cycles.
            const auto newest{quorum_block_processor.GetMinedCommitmentsUntilBlock(type, pindex, needed)};
            const int64_t oldest_base{int64_t{complete_base} - (int64_t{2} * needed - 1) * llmq_params->dkgInterval};
            mined = std::ranges::count_if(newest, [&](const CBlockIndex* base) { return base->nHeight >= oldest_base; });
            newest_cycle = std::ranges::any_of(newest, [&](const CBlockIndex* base) { return base->nHeight >= complete_base; });
        }
        check.quorums.push_back({type, static_cast<int>(mined), needed, newest_cycle});
        if (params.fP384SwitchNeedsQuorums && (static_cast<int>(mined) < needed || !newest_cycle)) check.passed = false;
    }
    return check;
}

void RecordP384SwitchCheck(const CBlockIndex* pindex, const CDeterministicMNList& mn_list,
                           const CQuorumBlockProcessor& quorum_block_processor, CEvoDB& evodb,
                           const Consensus::Params& params, const ChainstateManager& chainman,
                           std::optional<int> activation_height, bool v24_active)
{
    if (params.nP384ExclusiveDelay < 0 || !activation_height) return;
    // With the height fixed, the rule is recorded all the same, for the comparison below. Not
    // where the chain state holds the records of another rule: those are left as they are.
    const bool fixed{params.nP384ExclusiveHeight > 0};
    if (fixed && !IsP384RuleRecorded(evodb, chainman)) return;
    const int period{std::max(1, params.nP384SwitchPeriod)};
    const int64_t first{FirstP384SwitchCheckHeight(*activation_height, params)};
    if (pindex->nHeight < first || (pindex->nHeight - first) % period != 0) return;

    int before{0};
    if (pindex->nHeight - period >= first) {
        const CBlockIndex* const checked_before{pindex->GetAncestor(pindex->nHeight - period)};
        const auto record{ReadP384SwitchDecision(checked_before, evodb, P384SwitchRuleId(checked_before, chainman, *activation_height))};
        if (!record && fixed) {
            // a chain state that was built before the records were written with a fixed height
            LogPrintf("p384tvrf: no record of the switch check after block %d: the fixed height is not compared on this chain state\n", checked_before->nHeight);
            return;
        }
        if (!record) {
            // Without it this check cannot tell whether the stage has started. Not an answer of "no".
            throw P384SwitchRecordError(strprintf("p384tvrf: no record under the current parameters of the switch check "
                                                  "after block %d. %s", checked_before->nHeight, P384RebuildAdvice(chainman)));
        }
        before = *record;
    }
    int decided{before};
    if (before == 0 || before > pindex->nHeight) {
        // Not started: either nothing is named yet, or the next block is named and this is the
        // check that lets it stand
        const bool passed{EvaluateP384Switch(mn_list, pindex, quorum_block_processor, params, v24_active).passed};
        if (before == 0) {
            decided = passed ? pindex->nHeight + 1 + period : 0;
            if (passed) LogPrintf("p384tvrf: the check after block %d passed; the exclusive stage starts at height %d if the next check passes\n", pindex->nHeight, decided);
        } else if (passed) {
            LogPrintf("p384tvrf: the check after block %d passed as well; the exclusive stage starts at height %d\n", pindex->nHeight, decided);
        } else {
            decided = 0;
            LogPrintf("p384tvrf: the check after block %d failed; the exclusive stage does not start at height %d\n", pindex->nHeight, before);
        }
    }
    WriteP384SwitchDecision(pindex, evodb, P384SwitchRuleId(pindex, chainman, *activation_height), decided);
    if (fixed) {
        // A height that the chain does not decide is not the height of this chain: the node does
        // not go on under it. (A release fixes the height that the network's chain decided.)
        if (const auto contradiction{P384FixedHeightContradiction(params.nP384ExclusiveHeight, pindex->nHeight, decided, period)}) {
            throw P384SwitchRecordError("p384tvrf: " + *contradiction);
        }
    }
}

} // namespace llmq

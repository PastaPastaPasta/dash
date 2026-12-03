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

#include <algorithm>
#include <optional>

namespace llmq {

P384SwitchCheck EvaluateP384Switch(const CDeterministicMNList& mn_list, const CBlockIndex* pindex,
                                   const CQuorumBlockProcessor& quorum_block_processor, const Consensus::Params& params)
{
    P384SwitchCheck check;
    mn_list.ForEachMN(/*onlyValid=*/true, [&](const CDeterministicMN& dmn) {
        ++check.valid_masternodes;
        if (!dmn.pdmnState->pubKeyOperatorP384.IsNull()) ++check.keyed_masternodes;
    });
    check.passed = int64_t{check.keyed_masternodes} * 100 >= int64_t{check.valid_masternodes} * params.nP384SwitchKeyPercent;

    for (const auto type : {params.llmqTypeChainLocksP384, params.llmqTypeInstantSendP384, params.llmqTypePlatformP384,
                            params.llmqTypeMnhfP384}) {
        const auto llmq_params{type == Consensus::LLMQType::LLMQ_NONE ? std::nullopt : Params().GetLLMQ(type)};
        if (!llmq_params) continue;
        if (std::ranges::any_of(check.quorums, [&](const auto& seen) { return seen.type == type; })) continue;
        // A rotated type counts the newest quorum of each quorum index, which is what signing selects from
        const size_t mined{llmq_params->useRotation
                               ? quorum_block_processor.GetLastMinedCommitmentsPerQuorumIndexUntilBlock(type, pindex, 0).size()
                               : quorum_block_processor.GetMinedCommitmentsUntilBlock(type, pindex, llmq_params->signingActiveQuorumCount).size()};
        check.quorums.push_back({type, static_cast<int>(mined), llmq_params->signingActiveQuorumCount});
        if (params.fP384SwitchNeedsQuorums && static_cast<int>(mined) < llmq_params->signingActiveQuorumCount) check.passed = false;
    }
    return check;
}

void RecordP384SwitchCheck(const CBlockIndex* pindex, const CDeterministicMNList& mn_list,
                           const CQuorumBlockProcessor& quorum_block_processor, CEvoDB& evodb,
                           const Consensus::Params& params, std::optional<int> activation_height)
{
    if (params.nP384ExclusiveDelay < 0 || !activation_height) return;
    const int period{std::max(1, params.nP384SwitchPeriod)};
    const int64_t first{FirstP384SwitchCheckHeight(*activation_height, params)};
    if (pindex->nHeight < first || (pindex->nHeight - first) % period != 0) return;

    int decided{0};
    if (pindex->nHeight - period >= first) {
        decided = ReadP384SwitchDecision(pindex->GetAncestor(pindex->nHeight - period), evodb, params).value_or(0);
    }
    if (decided == 0 && EvaluateP384Switch(mn_list, pindex, quorum_block_processor, params).passed) {
        decided = pindex->nHeight + 1 + period;
        LogPrintf("p384tvrf: the check after block %d passed, the exclusive stage starts at height %d\n", pindex->nHeight, decided);
    }
    WriteP384SwitchDecision(pindex, evodb, params, decided);
}

} // namespace llmq

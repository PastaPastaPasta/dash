// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/p384_stage.h>

#include <chain.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <deploymentstatus.h>
#include <evo/deterministicmns.h>
#include <evo/evochainstate.h>
#include <evo/evodb.h>
#include <logging.h>
#include <llmq/blockprocessor.h>
#include <sync.h>
#include <validation.h>

#include <algorithm>
#include <map>
#include <ranges>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace llmq {

std::string_view ToString(P384Stage stage)
{
    switch (stage) {
    case P384Stage::INACTIVE:
        return "inactive";
    case P384Stage::KEYS:
        return "keys";
    case P384Stage::DKG:
        return "dkg";
    case P384Stage::SHADOW:
        return "shadow";
    case P384Stage::EXCLUSIVE:
        return "exclusive";
    } // no default case, so the compiler can warn about missing cases
    return "unknown";
}

P384Stage P384StageForHeight(int height, int activation_height, const Consensus::Params& params,
                             std::optional<int> exclusive_height)
{
    if (height < activation_height) return P384Stage::INACTIVE;
    const int64_t since{int64_t{height} - activation_height};
    if (since >= params.nP384SigningDelay) {
        return exclusive_height && height >= *exclusive_height ? P384Stage::EXCLUSIVE : P384Stage::SHADOW;
    }
    if (since >= params.nP384DkgDelay) return P384Stage::DKG;
    return P384Stage::KEYS;
}

bool IsP384DeploymentPossible(const Consensus::Params& params)
{
    return params.nP384ActivationHeight > 0 ||
           params.vDeployments[Consensus::DEPLOYMENT_P384TVRF].nStartTime != Consensus::BIP9Deployment::NEVER_ACTIVE;
}

bool IsP384DeploymentActive(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    if (const int fixed_height{chainman.GetConsensus().nP384ActivationHeight}; fixed_height > 0) {
        return pindexPrev != nullptr && pindexPrev->nHeight + 1 >= fixed_height;
    }
    if (!IsP384DeploymentPossible(chainman.GetConsensus())) return false;
    return DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_P384TVRF);
}

std::optional<int> GetP384ActivationHeight(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    if (!IsP384DeploymentActive(pindexPrev, chainman)) return std::nullopt;
    if (const int fixed_height{chainman.GetConsensus().nP384ActivationHeight}; fixed_height > 0) return fixed_height;
    return chainman.VersionBitsCacheFor(pindexPrev).StateSinceHeight(pindexPrev, chainman.GetConsensus(), Consensus::DEPLOYMENT_P384TVRF);
}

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

namespace {
const std::string DB_P384_SWITCH{"p384_switch"};

GlobalMutex g_switch_mutex;
//! A block the chain is checked after, with the rule it was checked by
using SwitchCheckId = std::tuple<uint256, int, int, int, bool>;
//! The first exclusive height that the check or an earlier one decided, or 0. A function of the
//! chain up to that block and of the rule, so shared by all chains.
std::map<SwitchCheckId, int> g_switch_decisions GUARDED_BY(g_switch_mutex);

SwitchCheckId MakeSwitchCheckId(const CBlockIndex* pindex, const Consensus::Params& params)
{
    return {pindex->GetBlockHash(), params.nP384ExclusiveDelay, params.nP384SwitchPeriod, params.nP384SwitchKeyPercent,
            params.fP384SwitchNeedsQuorums};
}

//! The height of the first block the chain is checked after
int64_t FirstSwitchCheckHeight(int activation_height, const Consensus::Params& params)
{
    return std::max<int64_t>(int64_t{activation_height} + params.nP384ExclusiveDelay - params.nP384SwitchPeriod - 1, 0);
}

//! The decision recorded for a block the chain was checked after; nullopt if none was recorded
std::optional<int> ReadSwitchDecision(const CBlockIndex* pindex, CEvoDB& evodb, const Consensus::Params& params)
{
    const SwitchCheckId id{MakeSwitchCheckId(pindex, params)};
    {
        LOCK(g_switch_mutex);
        if (const auto it{g_switch_decisions.find(id)}; it != g_switch_decisions.end()) return it->second;
    }
    int decided{0};
    if (!evodb.Read(std::make_pair(DB_P384_SWITCH, pindex->GetBlockHash()), decided)) return std::nullopt;
    LOCK(g_switch_mutex);
    g_switch_decisions.emplace(id, decided);
    return decided;
}
} // namespace

void RecordP384SwitchCheck(const CBlockIndex* pindex, const CDeterministicMNList& mn_list,
                           const CQuorumBlockProcessor& quorum_block_processor, CEvoDB& evodb, const ChainstateManager& chainman)
{
    const auto& params{chainman.GetConsensus()};
    if (params.nP384ExclusiveDelay < 0 || !IsP384DeploymentPossible(params)) return;
    // The deployment is active for the next block if it is for this one, which is all a check needs
    const auto activation_height{GetP384ActivationHeight(pindex, chainman)};
    if (!activation_height) return;
    const int period{std::max(1, params.nP384SwitchPeriod)};
    const int64_t first{FirstSwitchCheckHeight(*activation_height, params)};
    if (pindex->nHeight < first || (pindex->nHeight - first) % period != 0) return;

    int decided{0};
    if (pindex->nHeight - period >= first) {
        decided = ReadSwitchDecision(pindex->GetAncestor(pindex->nHeight - period), evodb, params).value_or(0);
    }
    if (decided == 0 && EvaluateP384Switch(mn_list, pindex, quorum_block_processor, params).passed) {
        decided = pindex->nHeight + 1 + period;
        LogPrintf("p384tvrf: the check after block %d passed, the exclusive stage starts at height %d\n", pindex->nHeight, decided);
    }
    evodb.Write(std::make_pair(DB_P384_SWITCH, pindex->GetBlockHash()), decided);
    LOCK(g_switch_mutex);
    g_switch_decisions.insert_or_assign(MakeSwitchCheckId(pindex, params), decided);
}

std::optional<int> GetP384ExclusiveHeight(const CBlockIndex* pindexTip, const ChainstateManager& chainman)
{
    const auto& params{chainman.GetConsensus()};
    if (pindexTip == nullptr || params.nP384ExclusiveDelay < 0) return std::nullopt;
    const auto activation_height{GetP384ActivationHeight(pindexTip, chainman)};
    if (!activation_height) return std::nullopt;
    const EvoChainState* const evo{chainman.ActiveEvoIfLoaded()};
    if (evo == nullptr) return std::nullopt;

    const int period{std::max(1, params.nP384SwitchPeriod)};
    const int64_t first{FirstSwitchCheckHeight(*activation_height, params)};
    if (pindexTip->nHeight < first) return std::nullopt;
    // The newest block at or below the tip that the chain is checked after carries the decision
    // of every check up to it. A block that was never connected has none, and decides nothing.
    const CBlockIndex* const checked{pindexTip->GetAncestor(pindexTip->nHeight - static_cast<int>((pindexTip->nHeight - first) % period))};
    const auto decided{ReadSwitchDecision(checked, *evo->evodb, params)};
    return !decided || *decided == 0 ? std::nullopt : decided;
}

std::optional<int> GetP384NextSwitchCheckHeight(const CBlockIndex* pindexTip, const ChainstateManager& chainman)
{
    const auto& params{chainman.GetConsensus()};
    if (pindexTip == nullptr || params.nP384ExclusiveDelay < 0 || GetP384ExclusiveHeight(pindexTip, chainman)) return std::nullopt;
    const auto activation_height{GetP384ActivationHeight(pindexTip, chainman)};
    if (!activation_height) return std::nullopt;
    const int period{std::max(1, params.nP384SwitchPeriod)};
    const int64_t first{FirstSwitchCheckHeight(*activation_height, params)};
    if (pindexTip->nHeight < first) return static_cast<int>(first);
    return static_cast<int>(pindexTip->nHeight + period - (pindexTip->nHeight - first) % period);
}

P384Stage GetP384Stage(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    const auto activation_height{GetP384ActivationHeight(pindexPrev, chainman)};
    if (!activation_height) return P384Stage::INACTIVE;
    const int height{pindexPrev == nullptr ? 0 : pindexPrev->nHeight + 1};
    const auto stage{P384StageForHeight(height, *activation_height, chainman.GetConsensus(), std::nullopt)};
    if (stage != P384Stage::SHADOW) return stage;
    return P384StageForHeight(height, *activation_height, chainman.GetConsensus(), GetP384ExclusiveHeight(pindexPrev, chainman));
}

P384Stage GetP384BaseStage(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    const auto activation_height{GetP384ActivationHeight(pindexPrev, chainman)};
    if (!activation_height) return P384Stage::INACTIVE;
    return P384StageForHeight(pindexPrev == nullptr ? 0 : pindexPrev->nHeight + 1, *activation_height,
                              chainman.GetConsensus(), std::nullopt);
}

P384Stage GetP384StageAtHeight(int height, const CBlockIndex* pindexTip, const ChainstateManager& chainman)
{
    if (pindexTip == nullptr || height <= 0) return P384Stage::INACTIVE;
    if (height <= pindexTip->nHeight) return GetP384Stage(pindexTip->GetAncestor(height - 1), chainman);
    const auto activation_height{GetP384ActivationHeight(pindexTip, chainman)};
    if (!activation_height) return P384Stage::INACTIVE;
    return P384StageForHeight(height, *activation_height, chainman.GetConsensus(), GetP384ExclusiveHeight(pindexTip, chainman));
}

Consensus::LLMQType GetInstantSendLLMQType(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    const auto& params{chainman.GetConsensus()};
    if (params.llmqTypeInstantSendP384 != Consensus::LLMQType::LLMQ_NONE &&
        GetP384Stage(pindexPrev, chainman) >= P384Stage::EXCLUSIVE) {
        return params.llmqTypeInstantSendP384;
    }
    return params.llmqTypeDIP0024InstantSend;
}

Consensus::LLMQType GetBLSTwin(Consensus::LLMQType p384_type, const Consensus::Params& params)
{
    switch (p384_type) {
    case Consensus::LLMQType::LLMQ_P384_CHAINLOCKS:
        return params.llmqTypeChainLocks;
    case Consensus::LLMQType::LLMQ_P384_INSTANTSEND:
        return params.llmqTypeDIP0024InstantSend;
    case Consensus::LLMQType::LLMQ_P384_PLATFORM:
        return params.llmqTypePlatform;
    case Consensus::LLMQType::LLMQ_P384_MNHF:
        return params.llmqTypeMnhf;
    default:
        return Consensus::LLMQType::LLMQ_NONE;
    }
}

} // namespace llmq

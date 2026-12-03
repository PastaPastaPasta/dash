// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/p384_stage.h>

#include <chain.h>
#include <consensus/params.h>
#include <deploymentstatus.h>
#include <validation.h>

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

P384Stage P384StageForHeight(int height, int activation_height, const Consensus::Params& params)
{
    if (height < activation_height) return P384Stage::INACTIVE;
    const int64_t since{int64_t{height} - activation_height};
    if (params.nP384ExclusiveDelay >= 0 && since >= params.nP384ExclusiveDelay) return P384Stage::EXCLUSIVE;
    if (since >= params.nP384SigningDelay) return P384Stage::SHADOW;
    if (since >= params.nP384DkgDelay) return P384Stage::DKG;
    return P384Stage::KEYS;
}

bool IsP384DeploymentActive(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    if (const int fixed_height{chainman.GetConsensus().nP384ActivationHeight}; fixed_height > 0) {
        return pindexPrev != nullptr && pindexPrev->nHeight + 1 >= fixed_height;
    }
    return DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_P384TVRF);
}

std::optional<int> GetP384ActivationHeight(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    if (!IsP384DeploymentActive(pindexPrev, chainman)) return std::nullopt;
    if (const int fixed_height{chainman.GetConsensus().nP384ActivationHeight}; fixed_height > 0) return fixed_height;
    return chainman.VersionBitsCacheFor(pindexPrev).StateSinceHeight(pindexPrev, chainman.GetConsensus(), Consensus::DEPLOYMENT_P384TVRF);
}

P384Stage GetP384Stage(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    const auto activation_height{GetP384ActivationHeight(pindexPrev, chainman)};
    if (!activation_height) return P384Stage::INACTIVE;
    return P384StageForHeight(pindexPrev == nullptr ? 0 : pindexPrev->nHeight + 1, *activation_height, chainman.GetConsensus());
}

P384Stage GetP384StageAtHeight(int height, const CBlockIndex* pindexTip, const ChainstateManager& chainman)
{
    if (pindexTip == nullptr || height <= 0) return P384Stage::INACTIVE;
    if (height <= pindexTip->nHeight) return GetP384Stage(pindexTip->GetAncestor(height - 1), chainman);
    const auto activation_height{GetP384ActivationHeight(pindexTip, chainman)};
    if (!activation_height) return P384Stage::INACTIVE;
    return P384StageForHeight(height, *activation_height, chainman.GetConsensus());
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

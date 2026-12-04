// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/p384_stage.h>

#include <chain.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <deploymentstatus.h>
#include <evo/evodb.h>
#include <hash.h>
#include <logging.h>
#include <serialize.h>
#include <sync.h>
#include <tinyformat.h>
#include <util/translation.h>
#include <validation.h>

#include <algorithm>
#include <map>
#include <string>
#include <tuple>
#include <utility>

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

const CBlockIndex* GetLastBLSBlock(const CBlockIndex* tip, const ChainstateManager& chainman)
{
    if (tip == nullptr || !IsP384DeploymentActive(tip, chainman)) return nullptr;
    const auto exclusive_height{GetP384ExclusiveHeight(tip, chainman)};
    // (the height is final with block E - 1: a named height can be withdrawn until then)
    if (!exclusive_height || tip->nHeight < *exclusive_height - 1) return nullptr;
    return tip->GetAncestor(*exclusive_height - 1);
}

BLSLocks GetBLSLocks(const CBlockIndex* tip, const ChainstateManager& chainman, const BLSLocksView& view)
{
    if (tip == nullptr || !IsP384DeploymentActive(tip, chainman)) return BLSLocks::BINDING;
    const auto exclusive_height{GetP384ExclusiveHeight(tip, chainman)};
    if (!exclusive_height) return BLSLocks::BINDING;
    const int last_bls_height{*exclusive_height - 1};
    if (tip->nHeight < last_bls_height) return BLSLocks::HANDOVER;
    if (view.cut_before) return BLSLocks::RETIRED;
    if (!view.waited) return BLSLocks::HANDOVER;
    if (tip->nHeight >= last_bls_height + BLS_LOCKS_CUT_DEPTH) return BLSLocks::RETIRED;
    return tip->nHeight >= *exclusive_height && view.highest_chainlock_height >= *exclusive_height ? BLSLocks::RETIRED
                                                                                                   : BLSLocks::HANDOVER;
}

bool IsBLSSigningOver(const Consensus::LLMQType type, const CBlockIndex* tip, const ChainstateManager& chainman)
{
    if (tip == nullptr || Consensus::IsLLMQTypeP384(type) || !IsP384DeploymentPossible(chainman.GetConsensus()))
        return false;
    if (GetP384Stage(tip->pprev, chainman) >= P384Stage::EXCLUSIVE) return true;
    const auto& params{chainman.GetConsensus()};
    return type == params.llmqTypeDIP0024InstantSend && type != params.llmqTypeChainLocks &&
           type != params.llmqTypePlatform && type != params.llmqTypeMnhf &&
           GetP384Stage(tip, chainman) >= P384Stage::EXCLUSIVE;
}

bool IsP384ActiveForBlockAfter(const uint256& prev_hash, const ChainstateManager& chainman)
{
    if (!IsP384DeploymentPossible(chainman.GetConsensus())) return false;
    LOCK(::cs_main);
    const CBlockIndex* const prev{chainman.m_blockman.LookupBlockIndex(prev_hash)};
    return IsP384DeploymentActive(prev != nullptr ? prev : chainman.ActiveTip(), chainman);
}

std::optional<int> GetP384ActivationHeight(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    if (!IsP384DeploymentActive(pindexPrev, chainman)) return std::nullopt;
    if (const int fixed_height{chainman.GetConsensus().nP384ActivationHeight}; fixed_height > 0) return fixed_height;
    return chainman.VersionBitsCacheFor(pindexPrev).StateSinceHeight(pindexPrev, chainman.GetConsensus(), Consensus::DEPLOYMENT_P384TVRF);
}

namespace {
//! A switch check: block hash -> (rule id, decided height). The first version of the record
//! ("p384_switch") held the height alone and is not read.
const std::string DB_P384_SWITCH{"p384_sw2"};
//! The parameters the chain state was built under
const std::string DB_P384_RULE{"p384_rule"};

struct SwitchRecord {
    uint256 rule_id;
    int32_t decided{0};
    SERIALIZE_METHODS(SwitchRecord, obj) { READWRITE(obj.rule_id, obj.decided); }
};

GlobalMutex g_switch_mutex;
//! A block the chain is checked after, with the rule it was checked by
using SwitchCheckId = std::pair<uint256, uint256>;
//! What ReadP384SwitchDecision returns. A function of the chain up to that block and of the
//! rule, so shared by all chains.
std::map<SwitchCheckId, int> g_switch_decisions GUARDED_BY(g_switch_mutex);
//! The static rule id that is known to be stored with the chain state
std::optional<uint256> g_recorded_rule GUARDED_BY(g_switch_mutex);

} // namespace

std::string P384RebuildAdvice(const ChainstateManager& chainman)
{
    // A node that prunes has not kept the blocks that -reindex-chainstate reads
    return strprintf("The chain state has to be rebuilt: restart with %s.",
                     chainman.m_blockman.IsPruneMode() ? "-reindex (the node prunes blocks, so they are downloaded again)"
                                                       : "-reindex-chainstate");
}

int64_t FirstP384SwitchCheckHeight(int activation_height, const Consensus::Params& params)
{
    // The chain is checked after the blocks at heights A + E - P - 1 + k * P. A check is made
    // when its block is connected with the deployment active for the next one, so the first
    // block that can be checked is A - 1: with a delay below the period the heights before it
    // are not check blocks, and the first check is the first of the sequence at or above A - 1.
    const int64_t period{std::max(1, params.nP384SwitchPeriod)};
    const int64_t earliest{int64_t{activation_height} - 1};
    int64_t first{int64_t{activation_height} + params.nP384ExclusiveDelay - period - 1};
    if (first < earliest) first += (earliest - first + period - 1) / period * period;
    return first;
}

uint256 P384StaticRuleId(const CChainParams& chainparams)
{
    const auto& params{chainparams.GetConsensus()};
    HashWriter hw{};
    // Where the checks are and what a check reads (EvaluateP384Switch), and nothing else: a
    // parameter that no check reads can change without a record becoming wrong
    hw << std::string{"p384tvrf-rule-3"};
    hw << params.nP384ExclusiveDelay << params.nP384SwitchPeriod << params.nP384SwitchKeyPercent << params.fP384SwitchNeedsQuorums;
    for (const auto type : {params.llmqTypeChainLocksP384, params.llmqTypeInstantSendP384, params.llmqTypePlatformP384,
                            params.llmqTypeMnhfP384}) {
        hw << static_cast<uint8_t>(type);
        if (const auto llmq_params{type == Consensus::LLMQType::LLMQ_NONE ? std::nullopt : chainparams.GetLLMQ(type)}) {
            hw << llmq_params->useRotation << llmq_params->dkgInterval << llmq_params->dkgMiningWindowEnd
               << llmq_params->signingActiveQuorumCount;
        }
    }
    return hw.GetHash();
}

uint256 P384SwitchRuleId(const CBlockIndex* check_block, const ChainstateManager& chainman, int activation_height)
{
    // A check reads whether v24 is active for its block. Once active it stays so on that chain,
    // so the height it is active from says what this check and every check before it read.
    const CBlockIndex* const prev{check_block->pprev};
    const int v24_height{DeploymentActiveAfter(prev, chainman, Consensus::DEPLOYMENT_V24)
                             ? chainman.VersionBitsCacheFor(prev).StateSinceHeight(prev, chainman.GetConsensus(), Consensus::DEPLOYMENT_V24)
                             : -1};
    HashWriter hw{};
    hw << P384StaticRuleId(chainman.GetParams()) << activation_height << v24_height;
    return hw.GetHash();
}

std::optional<int> ReadP384SwitchDecision(const CBlockIndex* pindex, CEvoDB& evodb, const uint256& rule_id)
{
    const SwitchCheckId id{pindex->GetBlockHash(), rule_id};
    {
        LOCK(g_switch_mutex);
        if (const auto it{g_switch_decisions.find(id)}; it != g_switch_decisions.end()) return it->second;
    }
    SwitchRecord record;
    if (!evodb.Read(std::make_pair(DB_P384_SWITCH, pindex->GetBlockHash()), record) || record.rule_id != rule_id) {
        return std::nullopt;
    }
    LOCK(g_switch_mutex);
    g_switch_decisions.emplace(id, record.decided);
    return record.decided;
}

P384SwitchRecordError::P384SwitchRecordError(const std::string& message) : evo::LocalStateError{message}
{
    LogPrintf("ERROR: %s\n", message);
}

void WriteP384SwitchDecision(const CBlockIndex* pindex, CEvoDB& evodb, const uint256& rule_id, int decided)
{
    evodb.Write(std::make_pair(DB_P384_SWITCH, pindex->GetBlockHash()), SwitchRecord{rule_id, decided});
    LOCK(g_switch_mutex);
    g_switch_decisions.insert_or_assign(SwitchCheckId{pindex->GetBlockHash(), rule_id}, decided);
}

void EnsureP384RuleRecorded(CEvoDB& evodb, const ChainstateManager& chainman)
{
    const uint256 rule_id{P384StaticRuleId(chainman.GetParams())};
    if (WITH_LOCK(g_switch_mutex, return g_recorded_rule == rule_id)) return;
    uint256 stored;
    if (!evodb.Read(DB_P384_RULE, stored)) {
        evodb.Write(DB_P384_RULE, rule_id);
    } else if (stored != rule_id) {
        // (with the height fixed no record is read for a stage, and none is written under another rule's name)
        if (chainman.GetConsensus().nP384ExclusiveHeight > 0) return;
        throw P384SwitchRecordError("p384tvrf: the chain state was built under other parameters of the switch rule. " + P384RebuildAdvice(chainman));
    }
    // Not remembered in memory here: the write belongs to a block that can still be rolled back.
    // Only a value that was read back is known to be stored.
    if (stored == rule_id) WITH_LOCK(g_switch_mutex, g_recorded_rule = rule_id);
}

bool IsP384RuleRecorded(CEvoDB& evodb, const ChainstateManager& chainman)
{
    uint256 stored;
    return evodb.Read(DB_P384_RULE, stored) && stored == P384StaticRuleId(chainman.GetParams());
}

namespace {
//! The block at or below `pindexTip` that carries the decision for the block after the tip, if
//! the chain has been checked at all by then
const CBlockIndex* SwitchCheckBlock(const CBlockIndex* pindexTip, int activation_height, const Consensus::Params& params)
{
    const int period{std::max(1, params.nP384SwitchPeriod)};
    const int64_t first{FirstP384SwitchCheckHeight(activation_height, params)};
    if (pindexTip->nHeight < first) return nullptr;
    return pindexTip->GetAncestor(pindexTip->nHeight - static_cast<int>((pindexTip->nHeight - first) % period));
}

//! Outer nullopt: the record is not available
std::optional<std::optional<int>> LookupExclusiveHeight(const CBlockIndex* pindexTip, const ChainstateManager& chainman,
                                                         CEvoDB* evodb)
{
    using Known = std::optional<int>;
    const auto& params{chainman.GetConsensus()};
    if (pindexTip == nullptr) return Known{};
    const auto activation_height{GetP384ActivationHeight(pindexTip, chainman)};
    if (!activation_height) return Known{};
    if (params.nP384ExclusiveHeight > 0) return Known{params.nP384ExclusiveHeight};
    if (params.nP384ExclusiveDelay < 0) return Known{};
    const CBlockIndex* const checked{SwitchCheckBlock(pindexTip, *activation_height, params)};
    if (checked == nullptr) return Known{};
    if (evodb == nullptr) evodb = chainman.ActiveEvoDbIfLoaded();
    if (evodb == nullptr) return std::nullopt;
    const auto decided{ReadP384SwitchDecision(checked, *evodb, P384SwitchRuleId(checked, chainman, *activation_height))};
    if (!decided) return std::nullopt;
    return *decided == 0 ? Known{} : Known{*decided};
}

//! For a tip whose newest check has no record here (its block was never connected by this
//! node): what the check before it, which does have one, settles about the block after the tip.
//! Outer nullopt: nothing, the answer depends on the check that is not known.
std::optional<std::optional<int>> LookupExclusiveHeightBeforeNewestCheck(const CBlockIndex* pindexTip, int activation_height,
                                                                         const ChainstateManager& chainman)
{
    using Known = std::optional<int>;
    const auto& params{chainman.GetConsensus()};
    CEvoDB* const evodb{chainman.ActiveEvoDbIfLoaded()};
    const CBlockIndex* const newest{SwitchCheckBlock(pindexTip, activation_height, params)};
    if (evodb == nullptr || newest == nullptr) return std::nullopt;
    const int period{std::max(1, params.nP384SwitchPeriod)};
    // The block after the tip is at most one period above `newest`, and a check that names a
    // height names the one a period and a block above itself. So if nothing was named before
    // `newest`, this block is not of the exclusive stage whatever `newest` found.
    if (newest->nHeight - period < FirstP384SwitchCheckHeight(activation_height, params)) return Known{};
    const CBlockIndex* const before{newest->GetAncestor(newest->nHeight - period)};
    const auto decided{ReadP384SwitchDecision(before, *evodb, P384SwitchRuleId(before, chainman, activation_height))};
    if (!decided) return std::nullopt;
    if (*decided == 0) return Known{};
    // Final by then: the stage had started, and no later check changes that
    if (*decided <= before->nHeight + 1) return Known{*decided};
    // Named by `before`, to be confirmed or withdrawn by `newest`
    return std::nullopt;
}

//! The newest check on the chain of `tip` that has a record, under whatever rule, and what it
//! decided. Nothing if no block down to `lowest` has one.
std::optional<std::pair<const CBlockIndex*, int>> NewestSwitchRecord(const CBlockIndex* tip, int lowest, CEvoDB& evodb)
{
    for (const CBlockIndex* pindex{tip}; pindex != nullptr && pindex->nHeight >= lowest; pindex = pindex->pprev) {
        SwitchRecord record;
        if (evodb.Read(std::make_pair(DB_P384_SWITCH, pindex->GetBlockHash()), record)) return std::make_pair(pindex, int{record.decided});
    }
    return std::nullopt;
}

[[noreturn]] void ThrowNoRecord(const CBlockIndex* pindexTip, const ChainstateManager& chainman)
{
    throw P384SwitchRecordError(strprintf("p384tvrf: no record under the current parameters of the switch check that the "
                                          "chain of block %s at height %d has passed. %s",
                                          pindexTip->GetBlockHash().ToString(), pindexTip->nHeight, P384RebuildAdvice(chainman)));
}
} // namespace

std::optional<int> GetP384ExclusiveHeight(const CBlockIndex* pindexTip, const ChainstateManager& chainman, CEvoDB* evodb)
{
    const auto known{LookupExclusiveHeight(pindexTip, chainman, evodb)};
    if (!known) ThrowNoRecord(pindexTip, chainman);
    return *known;
}

bool IsP384ExclusiveHeightFinal(int exclusive_height, const CBlockIndex* pindexTip, const ChainstateManager& chainman)
{
    // A height named by the newest check is confirmed by the check after the block before it,
    // and that block is at or below the tip exactly if the height is at most one above the tip.
    // A height fixed in the chain parameters is not named by a check.
    return chainman.GetConsensus().nP384ExclusiveHeight > 0 || (pindexTip != nullptr && exclusive_height <= pindexTip->nHeight + 1);
}

std::optional<std::string> P384FixedHeightContradiction(const int fixed, const int checked_height, const int decided, const int64_t period)
{
    if (decided == fixed) return std::nullopt;
    const bool is_final{decided != 0 && decided <= checked_height + 1};
    // A check that named nothing is followed by one that can name the height two periods and
    // a block above it; one that named another height by the check that withdraws it first
    const int64_t earliest{checked_height + (decided == 0 ? 2 : 3) * period + 1};
    if (!is_final && fixed >= earliest) return std::nullopt;
    return strprintf("The last stage of p384tvrf is fixed at height %d for this start, but the switch rule's check after block %d %s. "
                     "If the fixed height is the one of this network, the chain is not, or was built under another rule. ",
                     fixed, checked_height,
                     decided == 0 ? strprintf("had named no height, so that the stage could start at height %d at the earliest", earliest)
                     : is_final   ? strprintf("had decided height %d", decided)
                                  : strprintf("had named height %d", decided));
}

std::optional<bilingual_str> CheckP384SwitchRecords(const ChainstateManager& chainman, CEvoDB& evodb, const CBlockIndex* tip)
{
    const auto advice{Untranslated(P384RebuildAdvice(chainman))};
    auto other_parameters{
        Untranslated("The chain state was built under other parameters of the p384tvrf switch rule than "
                     "this node was started with. ") +
        advice};
    uint256 stored;
    const bool have_rule{evodb.Read(DB_P384_RULE, stored)};
    if (!IsP384DeploymentPossible(chainman.GetConsensus())) {
        // Built on a network on which the deployment could activate, started on one on which it cannot
        return have_rule ? std::make_optional(other_parameters) : std::nullopt;
    }
    if (const int fixed{chainman.GetConsensus().nP384ExclusiveHeight}; fixed > 0) {
        // No record is read for a stage. But a chain state that the rule built holds what the
        // rule decided for the blocks it connected, and the fixed height must not say otherwise.
        if (!have_rule || tip == nullptr) return std::nullopt;
        const auto activation_height{GetP384ActivationHeight(tip, chainman)};
        if (!activation_height) return std::nullopt;
        const auto newest{NewestSwitchRecord(tip, *activation_height - 1, evodb)};
        if (!newest) return std::nullopt;
        const auto& [checked, decided]{*newest};
        // The periods of the rule the records were made by, if it is not the one of this start
        const int64_t period{stored == P384StaticRuleId(chainman.GetParams()) ? std::max(1, chainman.GetConsensus().nP384SwitchPeriod)
                             : decided > checked->nHeight + 1    ? decided - checked->nHeight - 1
                                                                 : 1};
        if (const auto contradiction{P384FixedHeightContradiction(fixed, checked->nHeight, decided, period)}) {
            return Untranslated(*contradiction) + advice;
        }
        return std::nullopt;
    }
    if (have_rule) {
        if (stored != P384StaticRuleId(chainman.GetParams())) return other_parameters;
        WITH_LOCK(g_switch_mutex, g_recorded_rule = stored);
    } else if (tip != nullptr && IsP384DeploymentActive(tip, chainman)) {
        // The rule is stored with the first block that is connected with the deployment active
        // for the next one. A tip past that point without it was connected under parameters
        // that did not have the deployment active there.
        return other_parameters;
    }
    if (tip != nullptr && !LookupExclusiveHeight(tip, chainman, &evodb)) {
        return Untranslated("The chain state has no record under the current parameters of the p384tvrf switch "
                            "check that the chain has passed. ") + advice;
    }
    return std::nullopt;
}

std::optional<int> GetP384NextSwitchCheckHeight(const CBlockIndex* pindexTip, const ChainstateManager& chainman)
{
    const auto& params{chainman.GetConsensus()};
    if (pindexTip == nullptr || params.nP384ExclusiveDelay < 0 || params.nP384ExclusiveHeight > 0) return std::nullopt;
    // While a height is named but not final, the check that confirms it is the next one
    if (const auto named{GetP384ExclusiveHeight(pindexTip, chainman)};
        named && IsP384ExclusiveHeightFinal(*named, pindexTip, chainman)) {
        return std::nullopt;
    }
    const auto activation_height{GetP384ActivationHeight(pindexTip, chainman)};
    if (!activation_height) return std::nullopt;
    const int period{std::max(1, params.nP384SwitchPeriod)};
    const int64_t first{FirstP384SwitchCheckHeight(*activation_height, params)};
    if (pindexTip->nHeight < first) return static_cast<int>(first);
    return static_cast<int>(pindexTip->nHeight + period - (pindexTip->nHeight - first) % period);
}

P384Stage GetP384Stage(const CBlockIndex* pindexPrev, const ChainstateManager& chainman, CEvoDB* evodb)
{
    const auto activation_height{GetP384ActivationHeight(pindexPrev, chainman)};
    if (!activation_height) return P384Stage::INACTIVE;
    const int height{pindexPrev == nullptr ? 0 : pindexPrev->nHeight + 1};
    const auto stage{P384StageForHeight(height, *activation_height, chainman.GetConsensus(), std::nullopt)};
    if (stage != P384Stage::SHADOW) return stage;
    // A height the newest check named is above `height` while it is not final, so it does not
    // make this block one of the exclusive stage
    return P384StageForHeight(height, *activation_height, chainman.GetConsensus(), GetP384ExclusiveHeight(pindexPrev, chainman, evodb));
}

std::optional<P384Stage> TryGetP384Stage(const CBlockIndex* pindexPrev, const ChainstateManager& chainman)
{
    const auto activation_height{GetP384ActivationHeight(pindexPrev, chainman)};
    if (!activation_height) return P384Stage::INACTIVE;
    const int height{pindexPrev == nullptr ? 0 : pindexPrev->nHeight + 1};
    const auto stage{P384StageForHeight(height, *activation_height, chainman.GetConsensus(), std::nullopt)};
    if (stage != P384Stage::SHADOW) return stage;
    auto known{LookupExclusiveHeight(pindexPrev, chainman, nullptr)};
    if (!known) known = LookupExclusiveHeightBeforeNewestCheck(pindexPrev, *activation_height, chainman);
    if (!known) return std::nullopt;
    return P384StageForHeight(height, *activation_height, chainman.GetConsensus(), *known);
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
    if (height == pindexTip->nHeight + 1) return GetP384Stage(pindexTip, chainman);
    const auto activation_height{GetP384ActivationHeight(pindexTip, chainman)};
    if (!activation_height) return P384Stage::INACTIVE;
    auto exclusive_height{GetP384ExclusiveHeight(pindexTip, chainman)};
    if (exclusive_height && !IsP384ExclusiveHeightFinal(*exclusive_height, pindexTip, chainman)) exclusive_height.reset();
    return P384StageForHeight(height, *activation_height, chainman.GetConsensus(), exclusive_height);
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

// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_P384_STAGE_H
#define BITCOIN_LLMQ_P384_STAGE_H

#include <llmq/params.h>

#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

class CBlockIndex;
class CDeterministicMNList;
class CEvoDB;
class ChainstateManager;
namespace Consensus {
struct Params;
} // namespace Consensus

namespace llmq {
class CQuorumBlockProcessor;

/**
 * How far the P-384 threshold VRF deployment (DEPLOYMENT_P384TVRF) has progressed for a
 * block. Each stage includes the ones before it.
 */
enum class P384Stage : uint8_t {
    //! Not active: nothing differs from a chain without the deployment.
    INACTIVE,
    //! Masternodes can register P-384 operator keys.
    KEYS,
    //! The P-384 quorum types run their DKG and their commitments are mined.
    DKG,
    //! P-384 quorums sign next to the BLS quorums. Their ChainLocks are relayed, stored and
    //! mined into the coinbase, but BLS signatures still decide.
    SHADOW,
    //! Only P-384 signatures are accepted for ChainLocks, InstantSend, EHF signals and asset unlocks.
    EXCLUSIVE,
};

std::string_view ToString(P384Stage stage);

/**
 * The stage for a block at `height` when the deployment activated at `activation_height` and the
 * chain decided that the exclusive stage starts at `exclusive_height` (see GetP384ExclusiveHeight).
 */
P384Stage P384StageForHeight(int height, int activation_height, const Consensus::Params& params,
                             std::optional<int> exclusive_height);

/** Whether the deployment can become active with these parameters at all. On mainnet and testnet it cannot. */
bool IsP384DeploymentPossible(const Consensus::Params& params);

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
                           const CQuorumBlockProcessor& quorum_block_processor, CEvoDB& evodb, const ChainstateManager& chainman);

/**
 * The height of the first block of the exclusive stage, as far as the chain that ends in
 * `pindexTip` has decided it. The chain is checked after the blocks at heights
 * `activation + nP384ExclusiveDelay - nP384SwitchPeriod - 1 + k * nP384SwitchPeriod`; the stage
 * starts nP384SwitchPeriod blocks after the first check that passes. The returned height can be
 * above the tip, by at most nP384SwitchPeriod.
 */
std::optional<int> GetP384ExclusiveHeight(const CBlockIndex* pindexTip, const ChainstateManager& chainman);

/** The height after whose block the chain is checked next, if the exclusive stage is possible and not decided yet. */
std::optional<int> GetP384NextSwitchCheckHeight(const CBlockIndex* pindexTip, const ChainstateManager& chainman);

/** Whether the deployment is active for the block after `pindexPrev`. */
bool IsP384DeploymentActive(const CBlockIndex* pindexPrev, const ChainstateManager& chainman);

/** The height of the first block the deployment is active for, if it is active for the block after `pindexPrev`. */
std::optional<int> GetP384ActivationHeight(const CBlockIndex* pindexPrev, const ChainstateManager& chainman);

/** The stage whose rules apply to the block after `pindexPrev`. */
P384Stage GetP384Stage(const CBlockIndex* pindexPrev, const ChainstateManager& chainman);

/**
 * The same without the exclusive stage: what follows from the activation height alone. For
 * what must not depend on the masternode list or on mined commitments, which the start of the
 * exclusive stage is decided from.
 */
P384Stage GetP384BaseStage(const CBlockIndex* pindexPrev, const ChainstateManager& chainman);

/**
 * The stage for a block at `height` on the chain that ends in `pindexTip` or extends it.
 * A height above the tip gets the stage it will have as far as the chain up to the tip has
 * decided it: INACTIVE if the deployment is not active at the tip, and not EXCLUSIVE unless a
 * check at or below the tip has passed.
 */
P384Stage GetP384StageAtHeight(int height, const CBlockIndex* pindexTip, const ChainstateManager& chainman);

/**
 * The quorum type that signs InstantSend locks under the rules for the block after `pindexPrev`:
 * the BLS type until the exclusive stage, the P-384 type from then on. InstantSend has no
 * shadow stage: a lock per transaction from both schemes would double its signing work.
 */
Consensus::LLMQType GetInstantSendLLMQType(const CBlockIndex* pindexPrev, const ChainstateManager& chainman);

/** The BLS quorum type that holds the same role as a P-384 quorum type on this chain. */
Consensus::LLMQType GetBLSTwin(Consensus::LLMQType p384_type, const Consensus::Params& params);

} // namespace llmq

#endif // BITCOIN_LLMQ_P384_STAGE_H

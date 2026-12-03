// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_P384_STAGE_H
#define BITCOIN_LLMQ_P384_STAGE_H

#include <llmq/params.h>

#include <cstdint>
#include <optional>
#include <string_view>

class CBlockIndex;
class CEvoDB;
class ChainstateManager;
namespace Consensus {
struct Params;
} // namespace Consensus

namespace llmq {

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

/** The height of the first block the chain is checked after for the start of the exclusive stage. */
int64_t FirstP384SwitchCheckHeight(int activation_height, const Consensus::Params& params);

/**
 * The outcome recorded for `pindex`, a block the chain was checked after: the first height of
 * the exclusive stage that its check or an earlier one decided, 0 if none did. nullopt if
 * nothing was recorded, which is the case for a block that was never connected.
 */
std::optional<int> ReadP384SwitchDecision(const CBlockIndex* pindex, CEvoDB& evodb, const Consensus::Params& params);
void WriteP384SwitchDecision(const CBlockIndex* pindex, CEvoDB& evodb, const Consensus::Params& params, int decided);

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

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

/** The stage for a block at `height` when the deployment activated at `activation_height`. */
P384Stage P384StageForHeight(int height, int activation_height, const Consensus::Params& params);

/** Whether the deployment is active for the block after `pindexPrev`. */
bool IsP384DeploymentActive(const CBlockIndex* pindexPrev, const ChainstateManager& chainman);

/** The height of the first block the deployment is active for, if it is active for the block after `pindexPrev`. */
std::optional<int> GetP384ActivationHeight(const CBlockIndex* pindexPrev, const ChainstateManager& chainman);

/** The stage whose rules apply to the block after `pindexPrev`. */
P384Stage GetP384Stage(const CBlockIndex* pindexPrev, const ChainstateManager& chainman);

/**
 * The stage for a block at `height` on the chain that ends in `pindexTip` or extends it.
 * A height above the tip gets the stage it will have unless the deployment is not active
 * yet at the tip, in which case the answer is INACTIVE.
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

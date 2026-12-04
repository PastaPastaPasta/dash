// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_P384_STAGE_H
#define BITCOIN_LLMQ_P384_STAGE_H

#include <evo/snapshot_types.h>
#include <llmq/params.h>
#include <uint256.h>

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

class CBlockIndex;
class CChainParams;
class CEvoDB;
class ChainstateManager;
struct bilingual_str;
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
 * This node has no record of a switch check that the chain it is asked about has passed
 * through, or the record was made under other parameters. The chain is not at fault: the
 * node's own state cannot answer, and the answer must not be guessed. Validation stops the
 * node on it; the chain state has to be rebuilt.
 */
class P384SwitchRecordError : public evo::LocalStateError
{
public:
    //! Writes the message to the log as well: it is not a std::exception, so where nothing
    //! catches it by name the process ends, and the log is where the advice is then found
    explicit P384SwitchRecordError(const std::string& message);
};

/**
 * What identifies the rule by which the chain was checked after `check_block`, on a chain where
 * the deployment activated at `activation_height`: the static part below, that height, and the
 * height from which v24 is active for the checked block (-1 if it is not). A record is bound to
 * it, so a record made under other values of them is not found.
 */
uint256 P384SwitchRuleId(const CBlockIndex* check_block, const ChainstateManager& chainman, int activation_height);

/**
 * The part of the above that does not depend on the chain, from what the node was started with:
 * nP384ExclusiveDelay and nP384SwitchPeriod (which blocks are checked and which height a check
 * names), nP384SwitchKeyPercent, fP384SwitchNeedsQuorums, and for each of the four P-384 quorum
 * types its id, useRotation, dkgInterval, dkgMiningWindowEnd and signingActiveQuorumCount. That
 * is all a check reads; how the deployment came to activate and the other parameters of the
 * quorum types are not part of it.
 */
uint256 P384StaticRuleId(const CChainParams& chainparams);

/** What the operator is told to do when the records cannot answer. */
std::string P384RebuildAdvice(const ChainstateManager& chainman);

/**
 * The outcome recorded for `pindex`, a block the chain was checked after, under the rule
 * `rule_id`: the first height of the exclusive stage as far as the checks up to this one have
 * decided it, 0 if they have not. A height of `pindex->nHeight + 1` or below is final. A height
 * above that was decided by the check after this block and holds only if the next check, after
 * the block before that height, passes as well.
 * nullopt if there is no record under that rule: the block was never connected on this node, or
 * its record was made under other parameters.
 */
std::optional<int> ReadP384SwitchDecision(const CBlockIndex* pindex, CEvoDB& evodb, const uint256& rule_id);
void WriteP384SwitchDecision(const CBlockIndex* pindex, CEvoDB& evodb, const uint256& rule_id, int decided);

/**
 * Called once per connected block for which the deployment is active: the parameters the chain
 * state is being built under are stored with it the first time, and compared from then on.
 * @throws P384SwitchRecordError if the chain state was built under other parameters.
 */
void EnsureP384RuleRecorded(CEvoDB& evodb, const ChainstateManager& chainman);
//! Whether the chain state holds the records of the switch rule of this start
bool IsP384RuleRecorded(CEvoDB& evodb, const ChainstateManager& chainman);

/**
 * With the height of the exclusive stage fixed in the chain parameters, the switch rule goes on
 * recording what it decides on the chain, and nothing reads that for a stage. It is compared:
 * what says that the rule, on the chain of a check after block `checked_height` that decided
 * `decided`, does not start the stage at `fixed`. Nothing if it can still do so.
 */
std::optional<std::string> P384FixedHeightContradiction(int fixed, int checked_height, int decided, int64_t period);

/**
 * At startup: whether the chain state holds what the stage of the next block is decided from,
 * made under the parameters the node was started with. An error names what the operator must do.
 */
std::optional<bilingual_str> CheckP384SwitchRecords(const ChainstateManager& chainman, CEvoDB& evodb, const CBlockIndex* tip);

/**
 * The height of the first block of the exclusive stage, as far as the chain that ends in
 * `pindexTip` has decided it. The chain is checked after the blocks at heights
 * `activation + nP384ExclusiveDelay - nP384SwitchPeriod - 1 + k * nP384SwitchPeriod`. A check
 * that passes names the block nP384SwitchPeriod + 1 after it; the check after the block before
 * that one must pass as well, or the stage does not start and a later check begins again. The
 * returned height can therefore be above the tip, and is then not final (see
 * IsP384ExclusiveHeightFinal).
 *
 * The outcome of a check is a function of the chain up to the checked block, recorded when
 * that block is connected. `evodb` is the database of the chainstate that is validating; the
 * active one if null.
 * @throws P384SwitchRecordError if the record of the check is not available on this node.
 */
std::optional<int> GetP384ExclusiveHeight(const CBlockIndex* pindexTip, const ChainstateManager& chainman,
                                          CEvoDB* evodb = nullptr);

/** Whether a height returned by GetP384ExclusiveHeight for `pindexTip` can still be withdrawn. */
bool IsP384ExclusiveHeightFinal(int exclusive_height, const CBlockIndex* pindexTip, const ChainstateManager& chainman);

/** The height after whose block the chain is checked next, if the exclusive stage is possible and not decided yet. */
std::optional<int> GetP384NextSwitchCheckHeight(const CBlockIndex* pindexTip, const ChainstateManager& chainman);

/** Whether the deployment is active for the block after `pindexPrev`. */
bool IsP384DeploymentActive(const CBlockIndex* pindexPrev, const ChainstateManager& chainman);

/**
 * (dormancy, see Consensus::P384FormsScope) Whether the deployment is active for a block whose
 * parent has the hash `prev_hash`, to read the block as a block of its own place in the chain
 * before it is validated as one. If the parent is not known the block is not accepted whatever
 * it holds, and it is read as a block after the tip.
 */
bool IsP384ActiveForBlockAfter(const uint256& prev_hash, const ChainstateManager& chainman);

/** The height of the first block the deployment is active for, if it is active for the block after `pindexPrev`. */
std::optional<int> GetP384ActivationHeight(const CBlockIndex* pindexPrev, const ChainstateManager& chainman);

/**
 * The stage whose rules apply to the block after `pindexPrev`.
 * @throws P384SwitchRecordError as GetP384ExclusiveHeight does.
 */
P384Stage GetP384Stage(const CBlockIndex* pindexPrev, const ChainstateManager& chainman, CEvoDB* evodb = nullptr);

/**
 * The same for a block that need not be on a chain this node has connected, as a peer can name
 * one: nullopt where GetP384Stage would throw.
 */
std::optional<P384Stage> TryGetP384Stage(const CBlockIndex* pindexPrev, const ChainstateManager& chainman);

/**
 * The same without the exclusive stage: what follows from the activation height alone. For
 * what must not depend on the masternode list or on mined commitments, which the start of the
 * exclusive stage is decided from.
 */
P384Stage GetP384BaseStage(const CBlockIndex* pindexPrev, const ChainstateManager& chainman);

/**
 * The stage for a block at `height` on the chain that ends in `pindexTip` or extends it.
 * A height above the tip gets the stage it will have as far as the chain up to the tip has
 * decided it: INACTIVE if the deployment is not active at the tip, and EXCLUSIVE only for the
 * next block or once the start of that stage is final.
 * @throws P384SwitchRecordError as GetP384ExclusiveHeight does.
 */
P384Stage GetP384StageAtHeight(int height, const CBlockIndex* pindexTip, const ChainstateManager& chainman);

/**
 * The quorum type that locks transactions alone under the rules for the block after
 * `pindexPrev`: the BLS type until the exclusive stage, the P-384 type from then on. (Between
 * the block that names that stage and its start the P-384 type locks what the BLS type has
 * locked, see BLSLocks.)
 */
Consensus::LLMQType GetInstantSendLLMQType(const CBlockIndex* pindexPrev, const ChainstateManager& chainman);

/**
 * What a node does with the InstantSend locks of the BLS quorums. The P-384 deployment ends
 * them: from the first block of its exclusive stage (height E) the P-384 quorums lock alone.
 * E is named a switch period ahead and is final with block E - 1.
 *
 * A lock of a BLS quorum that a node holds binds every block and the mempool at any time, as
 * it does without this deployment, until its transaction has the lock of a P-384 quorum or is
 * in a block that a ChainLock holds. What changes is which locks a node takes, and that does
 * not follow from the node's own tip: nodes a block apart would then take different locks.
 * (See the DIP, "Locks at the switch".)
 */
enum class BLSLocks : uint8_t {
    //! As ever: no height E is named at the tip.
    BINDING,
    //! E is named, and the node has not passed its cut. BLS locks are taken as ever. The P-384
    //! quorums lock every transaction that holds one, and such a lock carries the BLS quorum's
    //! signature: a lock of the P-384 quorums alone is not taken.
    HANDOVER,
    //! The node has passed its cut (see GetBLSLocks). No BLS lock is taken any more; the ones
    //! held go on binding. The P-384 quorums lock alone.
    RETIRED,
};

//! How far past block E - 1 the tip of a node must be for the node to stop taking BLS locks
//! without a ChainLock: the cut of a network without ChainLocks, and of a node that connects
//! these blocks long after they were made.
static constexpr int BLS_LOCKS_CUT_DEPTH{8};

//! The least time between a node's seeing block E - 1 connected and its cut, by either rule. A
//! signing session that was open when its members reached block E - 1 can still end, and a
//! member drops a session that long after its last new share (CSigSharesManager): by then no
//! lock that honest members were making is still on its way. Blocks can follow block E - 1 at
//! once, one or eight of them, so the number of blocks says nothing about that.
static constexpr std::chrono::seconds BLS_LOCKS_CUT_DELAY{60};

//! What a node knows, beyond its tip, that decides whether it has passed its cut
struct BLSLocksView {
    //! The greatest height that a ChainLock names which this node verified (of either scheme,
    //! its block known or not) or which the coinbase of its tip proves. -1 if none.
    int highest_chainlock_height{-1};
    //! BLS_LOCKS_CUT_DELAY has passed since this node saw the block E - 1 of its chain connected
    //! (in this run or one before it), or the node never saw that and started with its chain
    //! BLS_LOCKS_CUT_DEPTH blocks past the block: what the delay waits for was over before it was up
    bool waited{false};
    //! The node passed its cut before, with the same block E - 1 in its chain
    bool cut_before{false};
};

/**
 * What a node with this tip does with BLS InstantSend locks.
 *
 * The BLS InstantSend quorums stop signing when a member's tip is block E - 1 (IsBLSSigningOver).
 * The cut is where a node stops taking their locks, and it is put well after that, so that no
 * lock the quorums were still making falls on both sides of different nodes' cuts.
 * BLS_LOCKS_CUT_DELAY has passed for the node (BLSLocksView::waited), and
 * - it holds a ChainLock for a block at height E or above with its tip at E or above (a whole
 *   block after the quorums stopped); or
 * - its tip is BLS_LOCKS_CUT_DEPTH blocks past E - 1.
 * A node that has passed its cut stays past it while that block E - 1 is in its chain.
 */
BLSLocks GetBLSLocks(const CBlockIndex* tip, const ChainstateManager& chainman, const BLSLocksView& view);

//! The block E - 1 of the chain of `tip`: the last block before the exclusive stage, with which
//! E is final. Null while the tip is below it or no height E is named.
const CBlockIndex* GetLastBLSBlock(const CBlockIndex* tip, const ChainstateManager& chainman);

/**
 * Whether the quorums of a BLS type have stopped signing at this tip: a member makes no share
 * and starts no session for them. Every BLS type has once the tip is a block of the exclusive
 * stage. The InstantSend type has one block earlier, with block E - 1 as the tip: what its
 * quorums lock must be done well before any node's cut, and the ChainLock of block E - 1,
 * which the ChainLock quorums sign with that block as the tip, is not theirs to make. (On a
 * chain that gives the type another role as well, it stops with the others.)
 */
bool IsBLSSigningOver(Consensus::LLMQType type, const CBlockIndex* tip, const ChainstateManager& chainman);

/** The BLS quorum type that holds the same role as a P-384 quorum type on this chain. */
Consensus::LLMQType GetBLSTwin(Consensus::LLMQType p384_type, const Consensus::Params& params);

} // namespace llmq

#endif // BITCOIN_LLMQ_P384_STAGE_H

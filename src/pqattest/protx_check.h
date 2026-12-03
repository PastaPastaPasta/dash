// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_PROTX_CHECK_H
#define BITCOIN_PQATTEST_PROTX_CHECK_H

#include <bls/scheme.h>
#include <evo/types.h>
#include <uint256.h>

#include <gsl/pointers.h>

class BlockValidationState;
class CBlockIndex;
class CDeterministicMNList;
class CDeterministicMNManager;
class CTransaction;
class TxValidationState;
namespace Consensus {
struct Params;
} // namespace Consensus

namespace pqattest {

//! How far above the including block an XMSS key's first height may lie: one week of blocks
inline constexpr int MAX_START_HEIGHT_AHEAD{4032};

/** The masternode holding the attestation key with this id in any slot, or null. */
/** What CheckProUpAttTx needs to know about the block the transaction would be in. */
struct AttestationTxRules {
    //! The deployment is active
    bool active{false};
    //! Operator-key authorisation has ended
    bool frozen{false};
    //! Scheme of the operator signature
    BLSScheme bls_scheme{BLSScheme::Basic};
};

[[nodiscard]] CDeterministicMNCPtr FindAttestationKeyHolder(const CDeterministicMNList& mn_list, const uint256& key_id);

/** Validates a ProUpAttTx for the block after pindexPrev against the masternode list of pindexPrev. */
bool CheckProUpAttTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                     CDeterministicMNManager& dmnman, const Consensus::Params& consensus_params,
                     const AttestationTxRules& rules, TxValidationState& state, bool check_sigs);

/** Applies a validated ProUpAttTx to the list being built for the block after
 *  pindexPrev. An update that an earlier transaction of the same block overtook
 *  (operator key changed, attestation keys changed, key registered) is ignored. */
bool ApplyProUpAttTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                     CDeterministicMNManager& dmnman, CDeterministicMNList& new_list, bool debug_logs,
                     BlockValidationState& state);

} // namespace pqattest

#endif // BITCOIN_PQATTEST_PROTX_CHECK_H

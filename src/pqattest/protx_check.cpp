// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/protx_check.h>

#include <bls/bls.h>
#include <chain.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <evo/deterministicmns.h>
#include <evo/dmnstate.h>
#include <evo/providertx.h>
#include <evo/specialtx.h>
#include <logging.h>
#include <pqattest/protx.h>

namespace pqattest {

CDeterministicMNCPtr FindAttestationKeyHolder(const CDeterministicMNList& mn_list, const uint256& key_id)
{
    CDeterministicMNCPtr holder;
    const auto visit = [&](const CDeterministicMNCPtr& dmn) {
        if (!holder && dmn->pdmnState->attKeys.HasId(key_id)) holder = dmn;
    };
    mn_list.ForEachMNShared(/*onlyValid=*/false, visit);
    mn_list.ForEachDepartedAttester(visit);
    return holder;
}

bool CheckProUpAttTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                     CDeterministicMNManager& dmnman, const Consensus::Params& consensus_params,
                     const AttestationTxRules& rules, TxValidationState& state, bool check_sigs)
{
    if (!rules.active) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-proupatt-too-early");
    }
    if (tx.nType != CProUpAttTx::SPECIALTX_TYPE) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-type");
    }
    const auto opt_ptx{GetTxPayload<CProUpAttTx>(tx)};
    if (!opt_ptx) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-payload");
    }
    if (!opt_ptx->IsTriviallyValid(state)) {
        // pass the state returned by the function above
        return false;
    }

    const int height{pindexPrev->nHeight + 1};
    const CAttestationKey& key{opt_ptx->key};
    const bool is_exit{opt_ptx->authType == CProUpAttTx::AUTH_EXIT};
    if (!consensus_params.pqcl.IsRegistrationScheme(key.SchemeByte())) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-scheme");
    }
    // The key says which chain it is for and, XMSS, which block height each of its leaves stands
    // for. A registration cannot give it another start height: not on this chain, not on
    // another branch of it, not on another network.
    if (!is_exit && !key.IsBoundTo(ChainId(consensus_params))) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-key-binding");
    }
    if (const auto xmss_height{key.XmssHeight()}; xmss_height && !is_exit) {
        if (*xmss_height < consensus_params.pqcl.minXmssHeight) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-xmss-height");
        }
        if (int64_t{key.StartHeight()} > int64_t{height} + MAX_START_HEIGHT_AHEAD) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-start-height");
        }
        if (key.LastHeight() < height) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-expired");
        }
    }
    if (opt_ptx->authType != CProUpAttTx::AUTH_OPERATOR &&
        (height > opt_ptx->nAuthExpiry || int64_t{opt_ptx->nAuthExpiry} > int64_t{height} + CProUpAttTx::MAX_AUTH_VALIDITY)) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-auth-expiry");
    }

    const auto mn_list{dmnman.GetListForBlock(pindexPrev)};
    // A departed attester has no operator key left to sign with; its attestation keys are frozen
    // and authorise themselves.
    const auto dmn{mn_list.GetListedMN(opt_ptx->proTxHash)};
    if (!dmn) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-hash");
    }
    // A key sits in one slot at a time. It may come back to a slot after it left one: what its
    // leaves stand for is fixed in the key itself (IsBoundTo), not by a record of where it was.
    if (!is_exit && FindAttestationKeyHolder(mn_list, key.GetId())) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-dup-key");
    }
    if (!CheckInputsHash(tx, *opt_ptx, state)) {
        // pass the state returned by the function above
        return false;
    }

    const CAttestationKey* const current{dmn->pdmnState->attKeys.Get(key.SchemeByte())};
    if (is_exit) {
        if (current == nullptr || *current != key) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-slot-empty");
        }
    } else if (rules.frozen) {
        if (opt_ptx->authType != CProUpAttTx::AUTH_ATTESTATION_KEY) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-frozen");
        }
        if (current == nullptr) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-slot-empty");
        }
    } else if (opt_ptx->authType != CProUpAttTx::AUTH_OPERATOR) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-auth-type");
    }

    if (check_sigs) {
        const uint256 chain_id{ChainId(consensus_params)};
        if (!is_exit && !VerifyManagement(key, PopHash(chain_id, opt_ptx->proTxHash, key), opt_ptx->vchPopSig)) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-pop");
        }
        if (opt_ptx->authType == CProUpAttTx::AUTH_OPERATOR) {
            // The transaction type is younger than the basic scheme on every chain
            CBLSSignature sig;
            sig.SetBytes(opt_ptx->vchAuthSig, BLSScheme::Basic);
            if (!sig.IsValid() || !sig.VerifyInsecure(dmn->pdmnState->pubKeyOperator.Get(),
                                                      ::SerializeSigHash(*opt_ptx), BLSScheme::Basic)) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-sig");
            }
        } else {
            const int32_t since{dmn->pdmnState->attKeys.SinceHeight(key.SchemeByte())};
            const uint256 auth_hash{
                is_exit ? ExitHash(chain_id, opt_ptx->proTxHash, key.GetId(), since, opt_ptx->nAuthExpiry)
                        : RotateHash(chain_id, opt_ptx->proTxHash, current->GetId(), since, key, opt_ptx->nAuthExpiry)};
            if (!VerifyManagement(*current, auth_hash, opt_ptx->vchAuthSig)) {
                return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-auth");
            }
        }
    }

    return true;
}

bool ApplyProUpAttTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev, CDeterministicMNManager& dmnman,
                     CDeterministicMNList& new_list, bool debug_logs, BlockValidationState& state)
{
    const auto opt_ptx{GetTxPayload<CProUpAttTx>(tx)};
    if (!opt_ptx) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-payload");
    }
    const auto ignored = [&](const char* why) {
        if (debug_logs) {
            LogPrintf("%s -- MN %s attestation key update at height %d %s, ignored\n", __func__,
                      opt_ptx->proTxHash.ToString(), pindexPrev->nHeight + 1, why);
        }
        return true;
    };

    // Per-transaction checks ran against the list of the previous block, so an earlier
    // transaction of this block is invisible to them. What an authorisation names is state of
    // that list, and the update has an effect only if that state still stands. It never makes
    // the block invalid: no ordering of individually valid transactions may do that.
    //
    // An attestation key names the key in its slot and nothing else. Whether its update takes
    // effect therefore depends on that slot alone, in whichever of the two maps the entry is
    // and has been: not on the operator key, not on the masternode still being one. Anything
    // more would hand whoever holds an operator, owner or collateral key a veto over every
    // rotation and exit, by a transaction placed ahead of it in the block.
    //
    // The operator key names itself: its update stands only while the masternode is one and
    // its operator key and keys are those the signature was checked against.
    const bool is_exit{opt_ptx->authType == CProUpAttTx::AUTH_EXIT};
    const bool by_operator{opt_ptx->authType == CProUpAttTx::AUTH_OPERATOR};
    const auto prev_list{dmnman.GetListForBlock(pindexPrev)};
    const bool departed{new_list.GetMN(opt_ptx->proTxHash) == nullptr};
    const auto dmn{new_list.GetListedMN(opt_ptx->proTxHash)};
    const auto prev_dmn{by_operator ? prev_list.GetMN(opt_ptx->proTxHash) : prev_list.GetListedMN(opt_ptx->proTxHash)};
    if (!dmn || !prev_dmn || (by_operator && departed)) {
        return ignored("names a masternode that left or joined the list in its block");
    }
    if (by_operator) {
        if (prev_dmn->pdmnState->OperatorKey().GetHash() != dmn->pdmnState->OperatorKey().GetHash() ||
            prev_dmn->pdmnState->attKeys != dmn->pdmnState->attKeys) {
            return ignored("overtaken within its block");
        }
    } else {
        const uint8_t scheme{opt_ptx->key.SchemeByte()};
        const CAttestationKey* const signer{prev_dmn->pdmnState->attKeys.Get(scheme)};
        const CAttestationKey* const in_slot{dmn->pdmnState->attKeys.Get(scheme)};
        if (signer == nullptr || in_slot == nullptr || *signer != *in_slot ||
            prev_dmn->pdmnState->attKeys.SinceHeight(scheme) != dmn->pdmnState->attKeys.SinceHeight(scheme)) {
            return ignored("names a slot that changed within its block");
        }
    }
    if (!is_exit && FindAttestationKeyHolder(new_list, opt_ptx->key.GetId()))
        return ignored("registers a key that is taken");

    auto new_state{std::make_shared<CDeterministicMNState>(*dmn->pdmnState)};
    if (is_exit) {
        new_state->attKeys.Remove(opt_ptx->key.SchemeByte());
    } else {
        new_state->attKeys.Set(opt_ptx->key, pindexPrev->nHeight + 1);
    }
    if (departed) {
        new_list.UpdateDepartedAttester(opt_ptx->proTxHash, new_state);
    } else {
        new_list.UpdateMN(opt_ptx->proTxHash, new_state);
    }
    if (debug_logs) {
        LogPrintf("%s -- MN %s attestation key %s at height %d: %s\n", __func__, opt_ptx->proTxHash.ToString(),
                  is_exit ? "removed" : "set", pindexPrev->nHeight + 1, opt_ptx->key.ToString());
    }
    return true;
}

} // namespace pqattest

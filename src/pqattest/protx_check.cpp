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
#include <evo/specialtxman.h>
#include <logging.h>
#include <pqattest/protx.h>

namespace pqattest {

CDeterministicMNCPtr FindAttestationKeyHolder(const CDeterministicMNList& mn_list, const uint256& key_id)
{
    CDeterministicMNCPtr holder;
    mn_list.ForEachMNShared(/*onlyValid=*/false, [&](const CDeterministicMNCPtr& dmn) {
        if (holder) return;
        for (const auto& key : dmn->pdmnState->attKeys.Keys()) {
            if (key->GetId() == key_id) {
                holder = dmn;
                return;
            }
        }
    });
    return holder;
}

bool CheckProUpAttTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                     CDeterministicMNManager& dmnman, const Consensus::Params& consensus_params,
                     const SpecialTxRules& rules, TxValidationState& state, bool check_sigs)
{
    if (!rules.pqcl) {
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
    if (!consensus_params.pqcl.IsRegistrationScheme(key.SchemeByte())) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-scheme");
    }
    if (const auto xmss_height{key.XmssHeight()}) {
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

    const auto mn_list{dmnman.GetListForBlock(pindexPrev)};
    const auto dmn{mn_list.GetMN(opt_ptx->proTxHash)};
    if (!dmn) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-protx-hash");
    }
    // A key is registered once, for one masternode and with one start height: the same XMSS key
    // under a second start height would bind its leaves to two heights each.
    if (FindAttestationKeyHolder(mn_list, key.GetId())) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-dup-key");
    }
    if (!CheckInputsHash(tx, *opt_ptx, state)) {
        // pass the state returned by the function above
        return false;
    }

    const CAttestationKey* const current{dmn->pdmnState->attKeys.Get(key.SchemeByte())};
    if (rules.pqcl_frozen) {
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
        if (!VerifyManagement(key, PopHash(chain_id, opt_ptx->proTxHash, key), opt_ptx->vchPopSig)) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-pop");
        }
        if (opt_ptx->authType == CProUpAttTx::AUTH_OPERATOR) {
            CBLSSignature sig;
            sig.SetBytes(opt_ptx->vchAuthSig, rules.bls_scheme);
            if (!sig.IsValid() || !sig.VerifyInsecure(dmn->pdmnState->pubKeyOperator.Get(),
                                                      ::SerializeSigHash(*opt_ptx), rules.bls_scheme)) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-sig");
            }
        } else if (!VerifyManagement(*current, RotateHash(chain_id, opt_ptx->proTxHash, current->GetId(), key),
                                     opt_ptx->vchAuthSig)) {
            return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-auth");
        }
    }

    return true;
}

bool ApplyProUpAttTx(const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                     CDeterministicMNManager& dmnman, CDeterministicMNList& new_list, bool debug_logs,
                     BlockValidationState& state)
{
    const auto opt_ptx{GetTxPayload<CProUpAttTx>(tx)};
    if (!opt_ptx) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-payload");
    }
    const auto dmn{new_list.GetMN(opt_ptx->proTxHash)};
    if (!dmn) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-protx-hash");
    }

    // Per-transaction checks ran against the list of the previous block, so an earlier
    // transaction of this block is invisible to them. Both authorisations name state of that
    // list: the operator key, or the key being replaced. If either has changed since, or the
    // key was registered meanwhile, the update has no effect. It does not make the block
    // invalid: no ordering of individually valid transactions may do that.
    const auto prev_dmn{dmnman.GetListForBlock(pindexPrev).GetMN(opt_ptx->proTxHash)};
    if (!prev_dmn || prev_dmn->pdmnState->OperatorKey().GetHash() != dmn->pdmnState->OperatorKey().GetHash() ||
        prev_dmn->pdmnState->attKeys != dmn->pdmnState->attKeys ||
        FindAttestationKeyHolder(new_list, opt_ptx->key.GetId())) {
        if (debug_logs) {
            LogPrintf("%s -- MN %s attestation key update at height %d overtaken within its block, ignored\n",
                      __func__, opt_ptx->proTxHash.ToString(), pindexPrev->nHeight + 1);
        }
        return true;
    }

    auto new_state{std::make_shared<CDeterministicMNState>(*dmn->pdmnState)};
    new_state->attKeys.Set(opt_ptx->key);
    new_list.UpdateMN(opt_ptx->proTxHash, new_state);
    if (debug_logs) {
        LogPrintf("%s -- MN %s attestation key set at height %d: %s\n", __func__, opt_ptx->proTxHash.ToString(),
                  pindexPrev->nHeight + 1, opt_ptx->key.ToString());
    }
    return true;
}

} // namespace pqattest

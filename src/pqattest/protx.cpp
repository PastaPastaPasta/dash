// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/protx.h>

#include <bls/bls.h>
#include <consensus/validation.h>
#include <tinyformat.h>
#include <util/strencodings.h>

#include <univalue.h>

bool CProUpAttTx::IsTriviallyValid(TxValidationState& state) const
{
    if (nVersion != CURRENT_VERSION) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-proupatt-version");
    }
    if (!key.IsWellFormed()) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-key");
    }
    if (authType != AUTH_OPERATOR && authType != AUTH_ATTESTATION_KEY && authType != AUTH_EXIT) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-auth-type");
    }
    // A key that leaves has nothing to prove possession for
    if (vchPopSig.size() != (authType == AUTH_EXIT ? 0 : key.SignatureSize())) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-pop-size");
    }
    // The size of a rotation signature depends on the key it replaces: only its absence is known here.
    if (authType == AUTH_OPERATOR ? vchAuthSig.size() != CBLSSignature::SerSize : vchAuthSig.empty()) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-auth-size");
    }
    if (authType == AUTH_OPERATOR ? nAuthExpiry != 0 : nAuthExpiry <= 0) {
        return state.Invalid(TxValidationResult::TX_BAD_SPECIAL, "bad-proupatt-auth-expiry");
    }
    return true;
}

std::string CProUpAttTx::ToString() const
{
    return strprintf("CProUpAttTx(nVersion=%d, proTxHash=%s, key=%s, authType=%d)", nVersion, proTxHash.ToString(),
                     key.ToString(), authType);
}

UniValue CProUpAttTx::ToJson() const
{
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("version", nVersion);
    ret.pushKV("proTxHash", proTxHash.ToString());
    ret.pushKV("attestationKey", key.ToJson());
    ret.pushKV("inputsHash", inputsHash.ToString());
    ret.pushKV("authType", authType);
    ret.pushKV("authExpiry", nAuthExpiry);
    return ret;
}

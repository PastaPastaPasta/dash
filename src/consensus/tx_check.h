// Copyright (c) 2017-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_TX_CHECK_H
#define BITCOIN_CONSENSUS_TX_CHECK_H

/**
 * Context-independent transaction checking code that can be called outside the
 * bitcoin server and doesn't depend on chain or mempool state. Transaction
 * verification code that does call server functions or depend on server state
 * belongs in tx_verify.h/cpp instead.
 */

class CTransaction;
class TxValidationState;

/** Context-independent validity checks */
/** `attestation_payload`: whether an attestation key update (special transaction type 13) may
 *  carry up to MAX_TX_EXTRA_PAYLOAD_ATTESTATION bytes of payload. False where the caller knows
 *  that the deployment of that type is not active for the transaction: it is then checked as
 *  every release from before the deployment checks it. */
bool CheckTransaction(const CTransaction& tx, TxValidationState& state, bool attestation_payload = true);

#endif // BITCOIN_CONSENSUS_TX_CHECK_H

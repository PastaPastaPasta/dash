// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_P384_CERT_H
#define BITCOIN_LLMQ_P384_CERT_H

#include <tvrf/tvrf.h>
#include <uint256.h>

namespace llmq {

/**
 * Check a P-384 quorum's certificate of `msg`.
 *
 * Checking costs two multi-scalar multiplications per signer, and the same certificate reaches
 * a node several times (as a recovered signature, in a ChainLock message, in a coinbase), so a
 * certificate that verified is remembered and a repeat costs one hash.
 */
[[nodiscard]] bool VerifyP384Certificate(const tvrf::QuorumKey& key, const uint256& msg, const tvrf::Certificate& cert);

/** Remember a certificate that this node built from partial evaluations it verified one by one. */
void NoteVerifiedP384Certificate(const tvrf::QuorumKey& key, const uint256& msg, const tvrf::Certificate& cert);

/** The same memory for other P-384 checks whose result depends only on the hashed data. */
[[nodiscard]] bool IsP384CheckRemembered(const uint256& check_id);
void RememberP384Check(const uint256& check_id);

} // namespace llmq

#endif // BITCOIN_LLMQ_P384_CERT_H

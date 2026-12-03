// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_P384_CERT_H
#define BITCOIN_LLMQ_P384_CERT_H

#include <tvrf/opkey.h>
#include <tvrf/tvrf.h>
#include <uint256.h>

#include <memory>
#include <vector>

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

/**
 * Check a member's ECDSA signature of `hash`, remembering signatures that verified. A final
 * commitment is relayed again each time it gains a signer; only the new signatures cost then.
 */
[[nodiscard]] bool VerifyP384MemberSig(const p384::Point& pubkey, const uint256& hash, const tvrf::EcdsaSig& sig);

/**
 * The quorum key for a verification vector, shared between everything that verifies with it.
 * Deriving the members' public shares is the expensive part of a first verification (about a
 * second for 400 members), and a quorum's vector is met in its relayed commitments, in the
 * mined one and in the quorum itself.
 */
std::shared_ptr<const tvrf::QuorumKey> SharedP384QuorumKey(const std::vector<p384::Point>& vvec, size_t members);

} // namespace llmq

#endif // BITCOIN_LLMQ_P384_CERT_H

// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_P384_CERT_H
#define BITCOIN_LLMQ_P384_CERT_H

#include <tvrf/opkey.h>
#include <tvrf/lazy.h>
#include <uint256.h>

#include <functional>
#include <memory>
#include <vector>

namespace llmq {

/** What a check of a certificate found, and with it what the check cost. */
enum class P384CertVerdict : uint8_t {
    VALID,
    //! Refused for its layout or for its first evaluation, at the cost of at most one evaluation.
    //! A peer whose chain has another commitment for the quorum sends such a certificate in good faith.
    REFUSED,
    //! The first evaluation is a member's and a later one is not. That costs up to a whole
    //! certificate and is nobody's mistake: whoever relays a certificate has verified it, and an
    //! evaluation that verifies comes from a member's key share.
    CRAFTED,
};

/**
 * Check a P-384 quorum's certificate of `msg`: the signer set has the quorum's size, exactly
 * `threshold` members signed, and every partial evaluation decodes and verifies. This is
 * tvrf::VerifyCertificate on the bytes, which decodes an evaluation only when it is its turn.
 *
 * Checking costs two multi-scalar multiplications per signer, and the same certificate reaches
 * a node several times (as a recovered signature, in a ChainLock message, in a coinbase), so a
 * certificate that verified is remembered by its bytes and a repeat costs one hash.
 */
[[nodiscard]] P384CertVerdict CheckP384Certificate(const tvrf::QuorumKey& key, const uint256& msg, const tvrf::LazyCertificate& cert);
[[nodiscard]] bool VerifyP384Certificate(const tvrf::QuorumKey& key, const uint256& msg, const tvrf::LazyCertificate& cert);

/**
 * The same memory for other P-384 checks whose result depends only on the data hashed into
 * `check_id`: runs `verify` unless a check with this id has passed before, and remembers a
 * pass. Block validation trusts this memory, so nothing records a result in it except the
 * check itself; a caller that built an object goes through here like one that received it.
 */
[[nodiscard]] bool P384CheckOnce(const uint256& check_id, const std::function<bool()>& verify);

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
/**
 * The same from the vector's bytes, which are decoded only if the key is not known yet.
 * Null if the vector is empty, has more members than a quorum can, or a point does not decode.
 */
std::shared_ptr<const tvrf::QuorumKey> SharedP384QuorumKey(const tvrf::LazyPoints& vvec, size_t members);

} // namespace llmq

#endif // BITCOIN_LLMQ_P384_CERT_H

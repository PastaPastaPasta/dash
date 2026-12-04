// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_P384_CERT_H
#define BITCOIN_LLMQ_P384_CERT_H

#include <saltedhasher.h>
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
 * certificate that verified is remembered by its bytes and a repeat costs one hash. Each
 * evaluation that verified is remembered as well: a certificate made of known evaluations and
 * one other costs that one, whoever sends it and however often it is varied.
 */
[[nodiscard]] P384CertVerdict CheckP384Certificate(const tvrf::QuorumKey& key, const uint256& msg, const tvrf::LazyCertificate& cert);
[[nodiscard]] bool VerifyP384Certificate(const tvrf::QuorumKey& key, const uint256& msg, const tvrf::LazyCertificate& cert);

/**
 * A memory of the same kind for the checks of a final commitment whose result depends only on
 * the data hashed into `check_id`: runs `verify` unless a check with this id has passed before,
 * and remembers a pass. Block validation trusts this memory, so nothing records a result in it
 * except the check itself; a caller that built an object goes through here like one that
 * received it. It is a memory of its own, as the one of a commitment's evaluations is: what a
 * node verified when the commitment was relayed is still known when its block is connected,
 * whatever number of certificates were verified in between.
 */
[[nodiscard]] bool P384CheckCommitmentOnce(const uint256& check_id, const std::function<bool()>& verify);

/**
 * Run check(i) for every i below `count`: the first one alone, the others on up to
 * P384_CHECK_THREADS threads when there is enough to share out. False if a check failed; the
 * checks after it may not have been run, and none is if the first one fails.
 */
[[nodiscard]] bool P384CheckAll(size_t count, const std::function<bool(size_t i, size_t thread)>& check);
inline constexpr size_t P384_CHECK_THREADS{4};

/**
 * The public share of member `index` of the quorum with this key. Deriving one costs a
 * multiplication per coefficient of the vector, so the shares of a key are kept, and several
 * threads can derive those of different members at the same time.
 */
p384::Point P384PublicShare(const tvrf::QuorumKey& key, size_t index);

/** The signature of a member of a final commitment, with the key it is checked against. */
struct P384MemberSig {
    p384::Point pubkey;
    tvrf::EcdsaSig sig;
};

/**
 * The checks of a final commitment that were made for the first time and passed. Only a key
 * holder can make a node count one: a signature or an evaluation that passes comes from a
 * member's key, and each is remembered by its bytes, so the same one is not counted again in
 * whatever commitment it comes back.
 */
struct P384CommitmentWork {
    size_t member_sigs{0};
    size_t evals{0};
    //! Those checks. What is in here is not verified again and not counted again, whatever the
    //! memory of verified signatures and evaluations, which every certificate shares, still holds.
    Uint256HashSet passed;
};

/**
 * Check the members' ECDSA signatures of `hash`, on several threads. Each signature that
 * verifies is remembered by itself: a final commitment is relayed again each time it gains a
 * signer, and only the new signatures cost then, also if another one of them fails.
 */
[[nodiscard]] bool VerifyP384MemberSigs(Span<const P384MemberSig> sigs, const uint256& hash, P384CommitmentWork* work = nullptr);
[[nodiscard]] inline bool VerifyP384MemberSig(const p384::Point& pubkey, const uint256& hash, const tvrf::EcdsaSig& sig)
{
    const P384MemberSig one{pubkey, sig};
    return VerifyP384MemberSigs({&one, 1}, hash);
}
/** How many of them VerifyP384MemberSigs would have to verify. */
size_t CountUnknownP384MemberSigs(Span<const P384MemberSig> sigs, const uint256& hash, const P384CommitmentWork* work = nullptr);

/**
 * CheckP384Certificate for the certificate of a final commitment: the evaluations are verified
 * on several threads, and each one that verifies is remembered by itself. Commitments for one
 * quorum differ in which members' evaluations their certificates hold, and an evaluation costs
 * once whatever number of them it is in.
 */
[[nodiscard]] bool VerifyP384CommitmentCertificate(const tvrf::QuorumKey& key, const uint256& msg,
                                                   const tvrf::LazyCertificate& cert, P384CommitmentWork* work = nullptr);
/** How many evaluations VerifyP384CommitmentCertificate would have to verify, given the key's id. */
size_t CountUnknownP384CommitmentEvals(const uint256& key_id, const uint256& msg, const tvrf::LazyCertificate& cert,
                                       const P384CommitmentWork* work = nullptr);
/** Drops every memory of verified signatures, evaluations, certificates and commitments. For tests. */
void P384ForgetChecks();
/** Drops the memories that the certificates of ordinary traffic fill and empty, as that traffic does in time. For tests. */
void P384ForgetCertificateChecks();
/** tvrf::QuorumKey::Id() of the key of this vector, without decoding it. */
uint256 P384QuorumKeyId(const tvrf::LazyPoints& vvec, size_t members);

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

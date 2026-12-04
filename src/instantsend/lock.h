// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INSTANTSEND_LOCK_H
#define BITCOIN_INSTANTSEND_LOCK_H

#include <bls/bls.h>
#include <consensus/consensus.h>
#include <serialize.h>
#include <llmq/params.h>
#include <tvrf/lazy.h>
#include <uint256.h>

#include <cstdint>
#include <memory>
#include <vector>

class CBlockIndex;
class COutPoint;
class CTransaction;

namespace instantsend {
struct InstantSendLock {
    static constexpr uint8_t CURRENT_VERSION{1};
    //! A lock signed by the P-384 InstantSend quorum type: p384Cert in place of sig
    static constexpr uint8_t P384_VERSION{2};
    //! The same with the signature of the BLS quorum for the same request after it: blsCycleHash and sig
    static constexpr uint8_t P384_WITH_BLS_VERSION{3};
    // An islock pins the same outpoints as the locked transaction's inputs, so it can
    // never carry more inputs than a consensus-valid transaction. Such a transaction must
    // fit in a block (MaxBlockSize()) and each transaction input (CTxIn) serializes to at
    // least 41 bytes (COutPoint 36 + scriptSig length 1 + nSequence 4), bounding it at
    // MaxBlockSize() / 41 inputs; the islock stores those inputs as 36-byte COutPoints.
    // Deriving from MaxBlockSize() keeps this cap in lockstep with any future block-size
    // change. The ceiling can never reject a valid islock, but it lets us drop oversized
    // locks before the O(n) hashing/dedup work and bounds each retained pending entry.
    static constexpr size_t MAX_INPUTS{MaxBlockSize() / 41};

    uint8_t nVersion{CURRENT_VERSION};
    std::vector<COutPoint> inputs;
    uint256 txid;
    uint256 cycleHash;
    CBLSLazySignature sig;
    tvrf::LazyCertificate p384Cert;
    //! The cycle of the BLS quorum that made sig, in a lock that carries both (cycleHash is the P-384 quorum's)
    uint256 blsCycleHash;

private:
    //! Whether the lock has a P-384 form. It has the form of the bytes it was read from, or the
    //! one its maker gave it, and keeps it: whatever a thread that looks at it later is deciding
    //! about, the lock is hashed and written as what it is.
    bool m_p384_form{false};

public:
    InstantSendLock() = default;

    [[nodiscard]] bool IsP384() const { return m_p384_form; }
    //! Whether it carries the BLS quorum's signature next to the certificate
    [[nodiscard]] bool HasBLSPart() const { return m_p384_form && nVersion == P384_WITH_BLS_VERSION; }
    //! Makes this the lock of the P-384 quorum with this certificate, with nothing of a BLS quorum
    void SetP384(const tvrf::LazyCertificate& cert)
    {
        nVersion = P384_VERSION;
        p384Cert = cert;
        sig = CBLSLazySignature{};
        blsCycleHash.SetNull();
        m_p384_form = true;
    }
    //! The same, carrying the signature that the BLS quorum of `bls_cycle_hash` made for the request
    void SetP384WithBLS(const tvrf::LazyCertificate& cert, const uint256& bls_cycle_hash, const CBLSLazySignature& bls_sig)
    {
        nVersion = P384_WITH_BLS_VERSION;
        p384Cert = cert;
        blsCycleHash = bls_cycle_hash;
        sig = bls_sig;
        m_p384_form = true;
    }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << nVersion << inputs << txid << cycleHash;
        if (!m_p384_form) {
            s << sig;
            return;
        }
        s << p384Cert;
        if (nVersion == P384_WITH_BLS_VERSION) s << blsCycleHash << sig;
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> nVersion >> inputs >> txid >> cycleHash;
        // (where the forms are unknown the version says nothing about the layout, as on a node without them)
        m_p384_form = (nVersion == P384_VERSION || nVersion == P384_WITH_BLS_VERSION) && Consensus::P384Possible();
        if (!m_p384_form) {
            s >> sig;
            return;
        }
        s >> p384Cert;
        if (nVersion == P384_WITH_BLS_VERSION) s >> blsCycleHash >> sig;
    }

    uint256 GetRequestId() const;
    bool TriviallyValid() const;
};

uint256 GenInputLockRequestId(const COutPoint& outpoint);

/** The cycleHash of a lock signed by the quorum with this base block: the hash of the first block of its DKG cycle. */
uint256 GetCycleHash(const CBlockIndex& quorum_base, int dkg_interval);

/** The outpoints an InstantSend lock on this transaction pins. These are the transaction's
 *  prevouts, except for asset unlock transactions, which have no inputs: an unlock's lock pins
 *  the synthetic outpoint {DIP-27 signing request id of its withdrawal index, 0}. Every
 *  instance of one withdrawal, whatever its version or txid, maps to that same outpoint, so a
 *  lock binds the withdrawal index to one txid and any other transaction claiming the index
 *  conflicts with it through the ordinary outpoint conflict handling. */
std::vector<COutPoint> GetLockInputs(const CTransaction& tx);

/** Whether GetLockInputs() is non-empty: the transaction spends outputs or is an asset unlock.
 *  Coinbase, quorum commitment and other input-less special transactions cannot be locked or
 *  conflict with a lock. */
bool HasLockInputs(const CTransaction& tx);

using InstantSendLockPtr = std::shared_ptr<InstantSendLock>;
} // namespace instantsend

#endif // BITCOIN_INSTANTSEND_LOCK_H

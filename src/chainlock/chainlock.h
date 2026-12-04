// Copyright (c) 2019-2026 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CHAINLOCK_CHAINLOCK_H
#define BITCOIN_CHAINLOCK_CHAINLOCK_H

#include <bls/bls.h>
#include <gsl/pointers.h>
#include <serialize.h>
#include <sync.h>
#include <tvrf/lazy.h>
#include <uint256.h>

#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

class CBlockIndex;
class CSporkManager;
class uint256;

namespace chainlock {

//! Depth of block including transactions before it's considered safe
static constexpr int32_t TX_CONFIRM_THRESHOLD{5};

struct ChainLockSig {
private:
    int32_t nHeight{-1};
    uint256 blockHash;
    CBLSSignature sig;
    //! Set for a ChainLock of the P-384 quorum type, which has this certificate in place of sig
    std::shared_ptr<const tvrf::LazyCertificate> m_p384_cert;

public:
    ChainLockSig();
    ~ChainLockSig();

    ChainLockSig(int32_t nHeight, const uint256& blockHash, const CBLSSignature& sig);
    ChainLockSig(int32_t nHeight, const uint256& blockHash, const tvrf::LazyCertificate& cert);

    [[nodiscard]] int32_t getHeight() const { return nHeight; }
    [[nodiscard]] const uint256& getBlockHash() const { return blockHash; }
    [[nodiscard]] const CBLSSignature& getSig() const { return sig; }
    [[nodiscard]] bool IsP384() const { return m_p384_cert != nullptr; }
    //! The certificate of a P-384 ChainLock. Must not be called on a BLS one.
    [[nodiscard]] const tvrf::LazyCertificate& getP384Cert() const { return *m_p384_cert; }
    [[nodiscard]] bool IsNull() const { return nHeight == -1 && blockHash == uint256(); }
    [[nodiscard]] std::string ToString() const;
    /**
     * What this ChainLock is announced and requested by. A BLS ChainLock is the hash of its
     * bytes. A block has many valid P-384 certificates, all of them the same ChainLock, so a
     * P-384 one is the hash of the height and block alone.
     */
    [[nodiscard]] uint256 GetHash() const;

    //! The BLS form (CLSIG), or the P-384 form (P384CLSIG) for a P-384 ChainLock
    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << nHeight << blockHash;
        if (m_p384_cert) {
            s << *m_p384_cert;
        } else {
            s << sig;
        }
    }
    //! Reads the BLS form. The P-384 form is read with P384ChainLockFormatter.
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> nHeight >> blockHash >> sig;
        m_p384_cert.reset();
    }
    template <typename Stream>
    void UnserializeP384(Stream& s)
    {
        auto cert{std::make_shared<tvrf::LazyCertificate>()};
        s >> nHeight >> blockHash >> *cert;
        sig = CBLSSignature{};
        m_p384_cert = std::move(cert);
    }
};

struct P384ChainLockFormatter {
    template <typename Stream>
    void Ser(Stream& s, const ChainLockSig& clsig) { s << clsig; }
    template <typename Stream>
    void Unser(Stream& s, ChainLockSig& clsig) { clsig.UnserializeP384(s); }
};

class Chainlocks
{
private:
    const CSporkManager& m_sporks;

    mutable Mutex cs;
    const CBlockIndex* bestChainLockBlockIndex GUARDED_BY(cs){nullptr};

    uint256 bestChainLockHash GUARDED_BY(cs);
    chainlock::ChainLockSig bestChainLock GUARDED_BY(cs);
    //! The last BLS ChainLocks that decided, kept once P-384 ones have replaced them in
    //! bestChainLock and bestChainLockWithKnownBlock. The coinbase goes on carrying a BLS one.
    chainlock::ChainLockSig m_last_bls_chainlock GUARDED_BY(cs);
    chainlock::ChainLockSig m_last_bls_chainlock_with_known_block GUARDED_BY(cs);
    const CBlockIndex* m_last_bls_chainlock_index GUARDED_BY(cs){nullptr};

    chainlock::ChainLockSig bestChainLockWithKnownBlock GUARDED_BY(cs);

    //! The best P-384 ChainLock while BLS ChainLocks still decide (the shadow stage). It is
    //! relayed, mined and reported, and enforces nothing. Once P-384 ChainLocks decide they
    //! go into bestChainLock.
    chainlock::ChainLockSig m_shadow_p384_chainlock GUARDED_BY(cs);
    const CBlockIndex* m_shadow_p384_chainlock_index GUARDED_BY(cs){nullptr};
    //! ChainLocks that verified and whose role is not known yet, by their hash: the block is not
    //! known, or the chain of the block has passed a switch check this node has not made. Only
    //! where the P-384 deployment can activate, where the role of a ChainLock depends on the
    //! chain its block is on.
    std::map<uint256, chainlock::ChainLockSig> m_held GUARDED_BY(cs);

public:
    explicit Chainlocks(const CSporkManager& sporkman);

    [[nodiscard]] bool IsEnabled() const;
    [[nodiscard]] bool IsSigningEnabled() const;

    [[nodiscard]] chainlock::ChainLockSig GetBestChainLock() const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    [[nodiscard]] int32_t GetBestChainLockHeight() const EXCLUSIVE_LOCKS_REQUIRED(!cs);
    //! The greatest height that a verified ChainLock of either scheme names, whatever its role
    //! and whether or not its block is known: that a quorum has signed for a block there. -1 if none.
    [[nodiscard]] int32_t GetHighestChainLockHeight() const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    [[nodiscard]] bool HasChainLock(int nHeight, const uint256& blockHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    [[nodiscard]] bool HasConflictingChainLock(int nHeight, const uint256& blockHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    //! Whether a new block on top of `tip` would be consistent with the best ChainLock.
    [[nodiscard]] bool CanBuildOn(const CBlockIndex& tip) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    bool UpdateBestChainlock(const uint256& hash, const chainlock::ChainLockSig& clsig, const CBlockIndex* pindex)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    //! Record a verified P-384 ChainLock that does not decide. False if it is not newer than the one held.
    bool UpdateShadowP384Chainlock(const chainlock::ChainLockSig& clsig, const CBlockIndex* pindex)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
    //! The newest P-384 ChainLock known, deciding or not, with its block if the block is known
    [[nodiscard]] std::pair<chainlock::ChainLockSig, const CBlockIndex*> GetBestP384Chainlock() const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
    //! GetBestChainLock() and GetBestChainlockWithPindex() restricted to BLS ChainLocks: the same
    //! answers until a P-384 ChainLock decides, and the last BLS ones from then on
    [[nodiscard]] chainlock::ChainLockSig GetBestBLSChainlock() const EXCLUSIVE_LOCKS_REQUIRED(!cs);
    [[nodiscard]] std::pair<chainlock::ChainLockSig, const CBlockIndex*> GetBestBLSChainlockWithPindex() const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    std::pair<chainlock::ChainLockSig, const CBlockIndex*> GetBestChainlockWithPindex() const
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    bool GetChainLockByHash(const uint256& hash, chainlock::ChainLockSig& ret) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    void AcceptedBlockHeader(gsl::not_null<const CBlockIndex*> pindexNew) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    void ResetChainlock() EXCLUSIVE_LOCKS_REQUIRED(!cs);

    //! Keeps a verified ChainLock whose role is not known yet. The lowest is dropped when there are too many.
    void HoldChainlock(const uint256& hash, const chainlock::ChainLockSig& clsig) EXCLUSIVE_LOCKS_REQUIRED(!cs);
    bool HoldsChainlockOf(const uint256& block_hash) const EXCLUSIVE_LOCKS_REQUIRED(!cs);
    //! Hands out the held ChainLocks of `block_hash`, or all of them, to be looked at again.
    std::vector<std::pair<uint256, chainlock::ChainLockSig>> TakeHeldChainlocks(const uint256* block_hash = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
};

} // namespace chainlock

#endif // BITCOIN_CHAINLOCK_CHAINLOCK_H

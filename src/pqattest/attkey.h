// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_ATTKEY_H
#define BITCOIN_PQATTEST_ATTKEY_H

#include <pqattest/pqsig.h>
#include <serialize.h>
#include <span.h>
#include <uint256.h>

#include <cstdint>
#include <ios>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

class UniValue;
namespace Consensus {
struct Params;
} // namespace Consensus

namespace pqattest {

/** XMSS leaves 0..15 of every key sign key-management messages (proof of
 *  possession, authorisation of a successor). The leaf for a block height is
 *  XMSS_MANAGEMENT_LEAVES + (height - startHeight). */
inline constexpr uint32_t XMSS_MANAGEMENT_LEAVES{16};

/** FIPS 204 context string of every ML-DSA signature made with an attestation key. */
inline constexpr std::string_view MLDSA_CONTEXT{"DashPQCL"};

/** A masternode's post-quantum attestation public key as registered on chain.
 *  Immutable once constructed, so its id is computed once. */
class CAttestationKey
{
    uint8_t m_scheme{0};
    int32_t m_start_height{0};
    std::vector<uint8_t> m_pubkey;
    uint256 m_id;

    void UpdateId();

public:
    CAttestationKey() = default;
    CAttestationKey(uint8_t scheme, int32_t start_height, std::vector<uint8_t> pubkey);

    [[nodiscard]] uint8_t SchemeByte() const { return m_scheme; }
    //! Only meaningful when IsWellFormed()
    [[nodiscard]] Scheme GetScheme() const { return static_cast<Scheme>(m_scheme); }
    [[nodiscard]] int32_t StartHeight() const { return m_start_height; }
    [[nodiscard]] const std::vector<uint8_t>& PubKey() const { return m_pubkey; }
    /** SHA256d(scheme || compactsize(len) || pubkey). The start height is not part of it. */
    [[nodiscard]] const uint256& GetId() const { return m_id; }
    [[nodiscard]] bool IsNull() const { return m_scheme == 0 && m_pubkey.empty(); }

    /** Known scheme, well-formed public key, and a start height that fits the scheme
     *  (0 for ML-DSA-65, not negative for XMSS). */
    [[nodiscard]] bool IsWellFormed() const;
    /** XMSS tree height, nullopt for other schemes or malformed keys. */
    [[nodiscard]] std::optional<int> XmssHeight() const;
    /** Exact length of a signature by this key, 0 if malformed. */
    [[nodiscard]] size_t SignatureSize() const;
    /** Last block height this key can attest: unlimited for ML-DSA-65,
     *  startHeight + 2^h - 17 for XMSS. Only for well-formed keys. */
    [[nodiscard]] int64_t LastHeight() const;
    /** Whether the key can attest every height in [first, last]. */
    [[nodiscard]] bool CoversHeights(int first, int last) const;
    /** The XMSS leaf bound to a height, nullopt if the key does not cover it or is not XMSS. */
    [[nodiscard]] std::optional<uint32_t> LeafForHeight(int height) const;

    friend bool operator==(const CAttestationKey& a, const CAttestationKey& b)
    {
        return a.m_scheme == b.m_scheme && a.m_start_height == b.m_start_height && a.m_pubkey == b.m_pubkey;
    }
    friend bool operator!=(const CAttestationKey& a, const CAttestationKey& b) { return !(a == b); }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << m_scheme << m_start_height << m_pubkey;
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> m_scheme >> m_start_height;
        const uint64_t size{ReadCompactSize(s)};
        if (size > MAX_PUBKEY_SIZE) throw std::ios_base::failure("attestation key too large");
        m_pubkey.resize(size);
        s.read(MakeWritableByteSpan(m_pubkey));
        UpdateId();
    }

    [[nodiscard]] std::string ToString() const;
    [[nodiscard]] UniValue ToJson() const;
};

/** What a simplified masternode list says about an attestation key: enough to select quorums and
 *  to check a key fetched separately, without carrying kilobytes of key in every list entry. */
struct CAttestationKeyRef {
    uint8_t scheme{0};
    int32_t startHeight{0};
    uint256 keyId;

    SERIALIZE_METHODS(CAttestationKeyRef, obj) { READWRITE(obj.scheme, obj.startHeight, obj.keyId); }

    friend bool operator==(const CAttestationKeyRef& a, const CAttestationKeyRef& b) = default;
    [[nodiscard]] UniValue ToJson() const;
};

/** The attestation keys of one masternode: at most one per scheme, ordered by
 *  scheme. Keys are shared between copies of the set, so copying masternode
 *  state does not copy kilobytes of key material. */
class CAttestationKeySet
{
    std::vector<std::shared_ptr<const CAttestationKey>> m_keys;

public:
    //! One slot per scheme byte that can ever be defined for registration
    static constexpr size_t MAX_KEYS{8};

    [[nodiscard]] bool empty() const { return m_keys.empty(); }
    [[nodiscard]] size_t size() const { return m_keys.size(); }
    [[nodiscard]] const std::vector<std::shared_ptr<const CAttestationKey>>& Keys() const { return m_keys; }
    [[nodiscard]] const CAttestationKey* Get(uint8_t scheme) const;
    //! Inserts the key or replaces the key of the same scheme
    void Set(CAttestationKey key);
    //! Empties the slot of a scheme
    void Remove(uint8_t scheme);
    void Clear() { m_keys.clear(); }
    [[nodiscard]] bool HasId(const uint256& key_id) const;
    [[nodiscard]] std::vector<CAttestationKeyRef> Refs() const;

    friend bool operator==(const CAttestationKeySet& a, const CAttestationKeySet& b);
    friend bool operator!=(const CAttestationKeySet& a, const CAttestationKeySet& b) { return !(a == b); }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        WriteCompactSize(s, m_keys.size());
        for (const auto& key : m_keys)
            s << *key;
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        m_keys.clear();
        const uint64_t count{ReadCompactSize(s)};
        if (count > MAX_KEYS) throw std::ios_base::failure("too many attestation keys");
        for (uint64_t i = 0; i < count; ++i) {
            auto key{std::make_shared<CAttestationKey>()};
            s >> *key;
            // One encoding per set: ordered by scheme without repeats
            if (!m_keys.empty() && key->SchemeByte() <= m_keys.back()->SchemeByte()) {
                throw std::ios_base::failure("attestation keys out of order");
            }
            m_keys.push_back(std::move(key));
        }
    }

    [[nodiscard]] std::string ToString() const;
    [[nodiscard]] UniValue ToJson() const;
};

/** Identifies the network in every signed message, so a key registered on two
 *  networks cannot have its signatures moved between them. The devnet genesis
 *  block where there is one, the genesis block otherwise. */
[[nodiscard]] uint256 ChainId(const Consensus::Params& params);

/** What a masternode signs to attest a block: the ChainLock message. */
[[nodiscard]] uint256 AttestationHash(const uint256& chain_id, int32_t height, const uint256& block_hash);
/** What a new key signs to prove possession when it is registered for a masternode. */
[[nodiscard]] uint256 PopHash(const uint256& chain_id, const uint256& pro_tx_hash, const CAttestationKey& key);
/** What the key in a slot signs to authorise its successor. The authorisation names the last
 *  block height it is good for: it is handed to whoever pays for the transaction. */
[[nodiscard]] uint256 RotateHash(const uint256& chain_id, const uint256& pro_tx_hash, const uint256& old_key_id,
                                 const CAttestationKey& new_key, int32_t expiry_height);
/** What the key in a slot signs to leave the slot empty. */
[[nodiscard]] uint256 ExitHash(const uint256& chain_id, const uint256& pro_tx_hash, const uint256& key_id,
                               int32_t expiry_height);
/** What the general signing interface signs: a request in a caller-named domain. */
[[nodiscard]] uint256 DomainSignHash(const uint256& chain_id, std::string_view domain, const uint256& request_id,
                                     const uint256& msg_hash);

/** Verifies an attestation of the block at `height`. For XMSS the signature
 *  must use exactly the leaf bound to that height. */
[[nodiscard]] bool VerifyAttestation(const CAttestationKey& key, const uint256& chain_id, int32_t height,
                                     const uint256& block_hash, Span<const uint8_t> sig);
/** Verifies a key-management signature (PopHash or RotateHash). For XMSS the
 *  signature must use a management leaf. */
[[nodiscard]] bool VerifyManagement(const CAttestationKey& key, const uint256& msg_hash, Span<const uint8_t> sig);
/** Verifies a DomainSignHash signature. Stateful schemes have no leaves for
 *  such messages, so only ML-DSA-65 keys can verify. */
[[nodiscard]] bool VerifyDomainSignature(const CAttestationKey& key, const uint256& sign_hash, Span<const uint8_t> sig);

} // namespace pqattest

#endif // BITCOIN_PQATTEST_ATTKEY_H

// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TVRF_OPKEY_H
#define BITCOIN_TVRF_OPKEY_H

#include <p384/p384.h>

#include <serialize.h>
#include <span.h>
#include <uint256.h>

#include <array>
#include <cstdint>
#include <ios>
#include <optional>
#include <string>
#include <vector>

/**
 * What a masternode's P-384 operator key is used for in a P-384 quorum: signing its DKG
 * messages and the final commitment, and receiving its encrypted DKG shares.
 */
namespace tvrf {

using p384::Point;
using p384::Scalar;

inline constexpr size_t ECDSA_SIG_SIZE{2 * p384::SCALAR_SIZE};

/**
 * A P-384 public key in its 49-byte compressed encoding, or no key, encoded as 49 zero
 * bytes. Kept as bytes so that it is cheap to store, compare and hash; Get() decodes it.
 * Deserialising accepts only a valid point or the all-zero encoding.
 */
class OperatorPubKey
{
    std::array<uint8_t, p384::POINT_SIZE> m_bytes{};

public:
    OperatorPubKey() = default;
    explicit OperatorPubKey(const Point& point) : m_bytes{point.ToCompressed()} {}

    static std::optional<OperatorPubKey> FromBytes(Span<const uint8_t> bytes);

    bool IsNull() const;
    /** The key as a point. Empty when there is no key. */
    std::optional<Point> Get() const;
    const std::array<uint8_t, p384::POINT_SIZE>& Bytes() const { return m_bytes; }
    std::string ToString() const;

    friend bool operator==(const OperatorPubKey& a, const OperatorPubKey& b) { return a.m_bytes == b.m_bytes; }
    friend bool operator!=(const OperatorPubKey& a, const OperatorPubKey& b) { return a.m_bytes != b.m_bytes; }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << Span{m_bytes};
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        std::array<uint8_t, p384::POINT_SIZE> bytes;
        s >> Span{bytes};
        const auto parsed{FromBytes(bytes)};
        if (!parsed) throw std::ios_base::failure("invalid p384 operator key");
        *this = *parsed;
    }
};

/** An ECDSA P-384 signature as r || s, 48 big-endian bytes each, with s at most n / 2. */
struct EcdsaSig {
    std::array<uint8_t, ECDSA_SIG_SIZE> bytes{};

    bool IsNull() const;
    SERIALIZE_METHODS(EcdsaSig, obj) { READWRITE(Span{obj.bytes}); }
    friend bool operator==(const EcdsaSig& a, const EcdsaSig& b) { return a.bytes == b.bytes; }
};

/**
 * ECDSA over P-384 with SHA-384 (FIPS 186-5), the message being the 32 bytes of `hash`.
 * The nonce is derived from the key, the message and fresh randomness. Only the low-s form
 * is produced and accepted, so nobody but the signer can make a second signature.
 */
EcdsaSig SignEcdsa(const Scalar& seckey, const uint256& hash);
[[nodiscard]] bool VerifyEcdsa(const Point& pubkey, const uint256& hash, const EcdsaSig& sig);

//! Ciphertext of one share: 48 bytes of ChaCha20 output and the 16-byte Poly1305 tag.
inline constexpr size_t ENCRYPTED_SHARE_SIZE{p384::SCALAR_SIZE + 16};

/**
 * DKG shares encrypted to their recipients' operator keys with one ephemeral key.
 *
 * For recipient i with key Q_i the 32-byte key is the first 32 bytes of
 * SHA-384(tag || context || E || Q_i || i || x(e * Q_i)), where E = e * G is the ephemeral key,
 * and the share is sealed with ChaCha20-Poly1305 under a zero nonce. A recipient without a
 * key gets 64 zero bytes.
 */
struct EncryptedShares {
    Point ephemeral;
    std::vector<std::array<uint8_t, ENCRYPTED_SHARE_SIZE>> blobs;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << ephemeral;
        WriteCompactSize(s, blobs.size());
        for (const auto& blob : blobs) s << Span{blob};
    }
    template <typename Stream>
    void Unserialize(Stream& s);
};

/** One recipient's part of an EncryptedShares, as handed out when a member recovers its key share. */
struct EncryptedShare {
    Point ephemeral;
    std::array<uint8_t, ENCRYPTED_SHARE_SIZE> blob{};

    SERIALIZE_METHODS(EncryptedShare, obj) { READWRITE(obj.ephemeral, Span{obj.blob}); }
};

EncryptedShares EncryptShares(Span<const std::optional<Point>> recipients, Span<const Scalar> shares, const uint256& context);

/** Decrypt the share sealed for recipient `index`. Fails if the tag does not verify or the plaintext is not a scalar. */
std::optional<Scalar> DecryptShare(const EncryptedShare& encrypted, size_t index, const Scalar& seckey, const Point& pubkey,
                                   const uint256& context);

/** Decrypt the share at `index`. Fails if the tag does not verify or the plaintext is not a scalar. */
std::optional<Scalar> DecryptShare(const EncryptedShares& encrypted, size_t index, const Scalar& seckey, const Point& pubkey,
                                   const uint256& context);

template <typename Stream>
void EncryptedShares::Unserialize(Stream& s)
{
    s >> ephemeral;
    const uint64_t count{ReadCompactSize(s)};
    // Same bound as tvrf::MAX_MEMBERS.
    if (count > 400) throw std::ios_base::failure("tvrf encrypted shares: too many recipients");
    blobs.assign(count, {});
    for (auto& blob : blobs) s >> Span{blob};
}

} // namespace tvrf

#endif // BITCOIN_TVRF_OPKEY_H

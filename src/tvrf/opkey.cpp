// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <tvrf/opkey.h>

#include <crypto/chacha20poly1305.h>
#include <crypto/common.h>
#include <crypto/sha512.h>
#include <random.h>
#include <support/cleanse.h>
#include <tvrf/tvrf.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cassert>
#include <cstring>
#include <string_view>

namespace tvrf {
namespace {
constexpr std::string_view DST_ECDSA_NONCE{"DASH-TVRF-V01-ecdsa-nonce"};
constexpr std::string_view TAG_SHARE_KEY{"DASH-TVRF-V01-share-key"};

//! (n - 1) / 2, the largest s of a low-s signature.
constexpr std::array<uint8_t, p384::SCALAR_SIZE> HALF_ORDER{
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xe3, 0xb1, 0xa6, 0xc0, 0xfa, 0x1b, 0x96, 0xef,
    0xac, 0x0d, 0x06, 0xd9, 0x24, 0x58, 0x53, 0xbd, 0x76, 0x76, 0x0c, 0xb5, 0x66, 0x62, 0x94, 0xb9};

bool IsLowS(Span<const uint8_t> s)
{
    return !std::lexicographical_compare(HALF_ORDER.begin(), HALF_ORDER.end(), s.begin(), s.end());
}

std::array<uint8_t, CSHA384::OUTPUT_SIZE> Digest(const uint256& hash)
{
    std::array<uint8_t, CSHA384::OUTPUT_SIZE> digest;
    CSHA384().Write(hash.begin(), hash.size()).Finalize(digest.data());
    return digest;
}

std::array<uint8_t, AEADChaCha20Poly1305::KEYLEN> ShareKey(const uint256& context, const Point& ephemeral,
                                                           const Point& recipient, size_t index, const Point& shared)
{
    const auto raw{shared.ToRaw()};
    // The shared point is a non-zero multiple of a valid point, so it is never the identity.
    assert(raw.has_value());
    const uint8_t tag_len{static_cast<uint8_t>(TAG_SHARE_KEY.size())};
    uint8_t index_le[4];
    WriteLE32(index_le, static_cast<uint32_t>(index));
    uint8_t digest[CSHA384::OUTPUT_SIZE];
    CSHA384()
        .Write(&tag_len, 1)
        .Write(UCharCast(TAG_SHARE_KEY.data()), TAG_SHARE_KEY.size())
        .Write(context.begin(), context.size())
        .Write(ephemeral.ToCompressed().data(), p384::POINT_SIZE)
        .Write(recipient.ToCompressed().data(), p384::POINT_SIZE)
        .Write(index_le, sizeof(index_le))
        .Write(raw->data(), p384::SCALAR_SIZE)
        .Finalize(digest);
    std::array<uint8_t, AEADChaCha20Poly1305::KEYLEN> key;
    std::memcpy(key.data(), digest, key.size());
    memory_cleanse(digest, sizeof(digest));
    return key;
}
} // namespace

std::optional<OperatorPubKey> OperatorPubKey::FromBytes(Span<const uint8_t> bytes)
{
    if (bytes.size() != p384::POINT_SIZE) return std::nullopt;
    OperatorPubKey key;
    std::copy(bytes.begin(), bytes.end(), key.m_bytes.begin());
    if (!key.IsNull() && !Point::FromCompressed(bytes)) return std::nullopt;
    return key;
}

bool OperatorPubKey::IsNull() const
{
    return std::all_of(m_bytes.begin(), m_bytes.end(), [](uint8_t b) { return b == 0; });
}

std::optional<Point> OperatorPubKey::Get() const { return Point::FromCompressed(m_bytes); }

std::string OperatorPubKey::ToString() const { return HexStr(m_bytes); }

bool EcdsaSig::IsNull() const
{
    return std::all_of(bytes.begin(), bytes.end(), [](uint8_t b) { return b == 0; });
}

EcdsaSig SignEcdsa(const Scalar& seckey, const uint256& hash)
{
    const auto digest{Digest(hash)};
    const auto seckey_bytes{seckey.ToBytes()};
    std::array<uint8_t, p384::SCALAR_SIZE + 32 + CSHA384::OUTPUT_SIZE> input;
    std::array<uint8_t, p384::WIDE_SIZE> wide;
    EcdsaSig sig;
    while (true) {
        std::memcpy(input.data(), seckey_bytes.data(), seckey_bytes.size());
        GetStrongRandBytes(Span{input}.subspan(p384::SCALAR_SIZE, 32));
        std::memcpy(input.data() + p384::SCALAR_SIZE + 32, digest.data(), digest.size());
        p384::ExpandMessageXmdSha384(input, MakeUCharSpan(DST_ECDSA_NONCE), wide);
        const auto nonce{Scalar::FromWideBytes(wide).ToBytes()};
        if (dash_p384_ecdsa_sign(sig.bytes.data(), digest.data(), seckey_bytes.data(), nonce.data())) break;
    }
    memory_cleanse(input.data(), input.size());
    memory_cleanse(wide.data(), wide.size());

    const Span<uint8_t> s{Span{sig.bytes}.subspan(p384::SCALAR_SIZE)};
    if (!IsLowS(s)) {
        const auto negated{Scalar::FromBytes(s)->Negate().ToBytes()};
        std::memcpy(s.data(), negated.data(), negated.size());
    }
    return sig;
}

bool VerifyEcdsa(const Point& pubkey, const uint256& hash, const EcdsaSig& sig)
{
    if (!IsLowS(Span{sig.bytes}.subspan(p384::SCALAR_SIZE))) return false;
    const auto raw{pubkey.ToRaw()};
    if (!raw) return false;
    return dash_p384_ecdsa_verify(Digest(hash).data(), raw->data(), sig.bytes.data()) != 0;
}

EncryptedShares EncryptShares(Span<const std::optional<Point>> recipients, Span<const Scalar> shares, const uint256& context)
{
    assert(recipients.size() == shares.size());
    const Scalar ephemeral_key{RandomScalar()};
    EncryptedShares out;
    out.ephemeral = Point::MulGen(ephemeral_key);
    out.blobs.assign(recipients.size(), {});
    for (size_t i{0}; i < recipients.size(); ++i) {
        if (!recipients[i] || recipients[i]->IsIdentity()) continue;
        auto key{ShareKey(context, out.ephemeral, *recipients[i], i, recipients[i]->Mul(ephemeral_key))};
        const auto plain{shares[i].ToBytes()};
        AEADChaCha20Poly1305 aead{MakeByteSpan(key)};
        aead.Encrypt(MakeByteSpan(plain), {}, {0, 0}, MakeWritableByteSpan(out.blobs[i]));
        memory_cleanse(key.data(), key.size());
    }
    return out;
}

std::optional<Scalar> DecryptShare(const EncryptedShare& encrypted, size_t index, const Scalar& seckey, const Point& pubkey,
                                   const uint256& context)
{
    if (encrypted.ephemeral.IsIdentity() || seckey.IsZero()) return std::nullopt;
    auto key{ShareKey(context, encrypted.ephemeral, pubkey, index, encrypted.ephemeral.Mul(seckey))};
    std::array<uint8_t, p384::SCALAR_SIZE> plain;
    AEADChaCha20Poly1305 aead{MakeByteSpan(key)};
    const bool ok{aead.Decrypt(MakeByteSpan(encrypted.blob), {}, {0, 0}, MakeWritableByteSpan(plain))};
    memory_cleanse(key.data(), key.size());
    std::optional<Scalar> share;
    if (ok) share = Scalar::FromBytes(plain);
    memory_cleanse(plain.data(), plain.size());
    return share;
}

std::optional<Scalar> DecryptShare(const EncryptedShares& encrypted, size_t index, const Scalar& seckey, const Point& pubkey,
                                   const uint256& context)
{
    if (index >= encrypted.blobs.size()) return std::nullopt;
    return DecryptShare(EncryptedShare{encrypted.ephemeral, encrypted.blobs[index]}, index, seckey, pubkey, context);
}

} // namespace tvrf

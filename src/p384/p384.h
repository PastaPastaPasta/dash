// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_P384_P384_H
#define BITCOIN_P384_P384_H

#include <p384/backend.h>

#include <serialize.h>
#include <span.h>

#include <array>
#include <cstdint>
#include <ios>
#include <optional>
#include <string>
#include <vector>

/**
 * NIST P-384 group arithmetic for the threshold VRF in src/tvrf.
 *
 * The arithmetic is the verified HACL* code in src/hacl_p384, reached through
 * src/p384/backend.h. What is written here on top of it:
 *  - variable-time multi-scalar multiplication and fixed-base tables, for public data only;
 *  - hash-to-curve following RFC 9380, suite P384_XMD:SHA-384_SSWU_RO_.
 */
namespace p384 {

inline constexpr size_t SCALAR_SIZE{48};
inline constexpr size_t POINT_SIZE{49};
inline constexpr size_t WIDE_SIZE{72};

/** An integer modulo the group order n. The memory is wiped on destruction. */
class Scalar
{
    dash_p384_sc m_v{};

public:
    Scalar() = default;
    Scalar(const Scalar&) = default;
    Scalar& operator=(const Scalar&) = default;
    ~Scalar();

    explicit Scalar(uint64_t v) { m_v[0] = v; }

    /** Parse 48 big-endian bytes. Fails unless the value is below n. */
    static std::optional<Scalar> FromBytes(Span<const uint8_t> bytes);
    /** Reduce 72 big-endian bytes modulo n. The bias is below 2^-190. */
    static Scalar FromWideBytes(Span<const uint8_t> bytes);

    std::array<uint8_t, SCALAR_SIZE> ToBytes() const;

    bool IsZero() const { return dash_p384_sc_is_zero(m_v) != 0; }
    Scalar Inverse() const;
    Scalar Negate() const;

    friend Scalar operator+(const Scalar& a, const Scalar& b);
    friend Scalar operator-(const Scalar& a, const Scalar& b);
    friend Scalar operator*(const Scalar& a, const Scalar& b);
    friend bool operator==(const Scalar& a, const Scalar& b) { return dash_p384_sc_eq(a.m_v, b.m_v) != 0; }

    const uint64_t* Limbs() const { return m_v; }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << Span{ToBytes()};
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        std::array<uint8_t, SCALAR_SIZE> buf;
        s >> Span{buf};
        const auto parsed{FromBytes(buf)};
        if (!parsed) throw std::ios_base::failure("p384 scalar is not below the group order");
        *this = *parsed;
    }
};

/** Inverts every element in place with one modular inversion. Zero elements stay zero. Variable time. */
void BatchInvert(Span<Scalar> scalars);

/** A point on P-384, held in projective coordinates. The default value is the identity. */
class Point
{
    dash_p384_pt m_v;

public:
    Point() { dash_p384_pt_set_identity(m_v); }

    static Point Generator();
    /** Parse a SEC1 compressed point. The identity is not accepted. */
    static std::optional<Point> FromCompressed(Span<const uint8_t> bytes);
    /** SEC1 compressed encoding. The identity has none and gives 49 zero bytes, which FromCompressed rejects. */
    std::array<uint8_t, POINT_SIZE> ToCompressed() const;
    /** Affine x and y, 48 bytes each. Empty for the identity. */
    std::optional<std::array<uint8_t, 2 * SCALAR_SIZE>> ToRaw() const;

    bool IsIdentity() const { return dash_p384_pt_is_identity(m_v) != 0; }
    Point Double() const;
    Point Negate() const;
    /** Constant-time scalar multiplication. */
    Point Mul(const Scalar& k) const;
    /** Constant-time multiplication of the generator. */
    static Point MulGen(const Scalar& k);

    friend Point operator+(const Point& a, const Point& b);
    friend Point operator-(const Point& a, const Point& b) { return a + b.Negate(); }
    friend bool operator==(const Point& a, const Point& b) { return dash_p384_pt_eq(a.m_v, b.m_v) != 0; }

    const uint64_t* Limbs() const { return m_v; }
    uint64_t* Limbs() { return m_v; }

    std::string ToString() const;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << Span{ToCompressed()};
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        std::array<uint8_t, POINT_SIZE> buf;
        s >> Span{buf};
        const auto parsed{FromCompressed(buf)};
        if (!parsed) throw std::ios_base::failure("invalid p384 point");
        *this = *parsed;
    }
};

/** sum(scalars[i] * points[i]). Variable time: for public inputs only. */
Point MultiMulVartime(Span<const Scalar> scalars, Span<const Point> points);

/**
 * Multiples of one base point laid out so that a scalar multiplication needs no doublings.
 * Building it costs about four ordinary scalar multiplications, so it pays when the same
 * base is multiplied many times. Variable time: for public scalars only.
 */
class FixedBaseTable
{
    static constexpr size_t WINDOW_BITS{4};
    static constexpr size_t WINDOWS{384 / WINDOW_BITS};
    static constexpr size_t ROW{(size_t{1} << WINDOW_BITS) - 1};
    std::vector<Point> m_table;

public:
    explicit FixedBaseTable(const Point& base);
    Point MulVartime(const Scalar& k) const;
    /** The table for the generator, built on first use. */
    static const FixedBaseTable& Generator();
};

/** RFC 9380 expand_message_xmd with SHA-384. `out` may be at most 255 * 48 bytes, `dst` at most 255. */
void ExpandMessageXmdSha384(Span<const uint8_t> msg, Span<const uint8_t> dst, Span<uint8_t> out);

/** RFC 9380 hash_to_curve for the suite P384_XMD:SHA-384_SSWU_RO_. Never returns the identity for real inputs. */
Point HashToCurve(Span<const uint8_t> msg, Span<const uint8_t> dst);

/** RFC 9380 hash_to_field for the suite, returned as 48-byte field elements, for the test vectors. */
std::array<std::array<uint8_t, SCALAR_SIZE>, 2> HashToFieldForTest(Span<const uint8_t> msg, Span<const uint8_t> dst);

} // namespace p384

#endif // BITCOIN_P384_P384_H

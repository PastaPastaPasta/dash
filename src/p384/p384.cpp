// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <p384/p384.h>

#include <crypto/sha512.h>
#include <support/cleanse.h>
#include <util/strencodings.h>

#include <cassert>
#include <cstring>

namespace p384 {

Scalar::~Scalar() { memory_cleanse(m_v, sizeof(m_v)); }

std::optional<Scalar> Scalar::FromBytes(Span<const uint8_t> bytes)
{
    if (bytes.size() != SCALAR_SIZE) return std::nullopt;
    Scalar ret;
    if (!dash_p384_sc_from_bytes(ret.m_v, bytes.data())) return std::nullopt;
    return ret;
}

Scalar Scalar::FromWideBytes(Span<const uint8_t> bytes)
{
    assert(bytes.size() == WIDE_SIZE);
    Scalar ret;
    dash_p384_sc_from_bytes_wide(ret.m_v, bytes.data());
    return ret;
}

std::array<uint8_t, SCALAR_SIZE> Scalar::ToBytes() const
{
    std::array<uint8_t, SCALAR_SIZE> ret;
    dash_p384_sc_to_bytes(ret.data(), m_v);
    return ret;
}

Scalar Scalar::Inverse() const
{
    Scalar ret;
    dash_p384_sc_inv(ret.m_v, m_v);
    return ret;
}

Scalar Scalar::Negate() const { return Scalar{} - *this; }

Scalar operator+(const Scalar& a, const Scalar& b)
{
    Scalar ret;
    dash_p384_sc_add(ret.m_v, a.m_v, b.m_v);
    return ret;
}

Scalar operator-(const Scalar& a, const Scalar& b)
{
    Scalar ret;
    dash_p384_sc_sub(ret.m_v, a.m_v, b.m_v);
    return ret;
}

Scalar operator*(const Scalar& a, const Scalar& b)
{
    Scalar ret;
    dash_p384_sc_mul(ret.m_v, a.m_v, b.m_v);
    return ret;
}

void BatchInvert(Span<Scalar> scalars)
{
    // Montgomery's trick: prefix[i] is the product of the non-zero elements before i.
    std::vector<Scalar> prefix(scalars.size());
    Scalar acc{1};
    for (size_t i{0}; i < scalars.size(); ++i) {
        prefix[i] = acc;
        if (!scalars[i].IsZero()) acc = acc * scalars[i];
    }
    Scalar inv{acc.Inverse()};
    for (size_t i{scalars.size()}; i-- > 0;) {
        if (scalars[i].IsZero()) continue;
        const Scalar next{inv * scalars[i]};
        scalars[i] = inv * prefix[i];
        inv = next;
    }
}

Point Point::Generator()
{
    Point ret;
    dash_p384_pt_set_generator(ret.m_v);
    return ret;
}

std::optional<Point> Point::FromCompressed(Span<const uint8_t> bytes)
{
    if (bytes.size() != POINT_SIZE) return std::nullopt;
    Point ret;
    if (!dash_p384_pt_from_compressed(ret.m_v, bytes.data())) return std::nullopt;
    return ret;
}

std::array<uint8_t, POINT_SIZE> Point::ToCompressed() const
{
    std::array<uint8_t, POINT_SIZE> ret{};
    if (!dash_p384_pt_to_compressed(ret.data(), m_v)) ret.fill(0);
    return ret;
}

std::optional<std::array<uint8_t, 2 * SCALAR_SIZE>> Point::ToRaw() const
{
    std::array<uint8_t, 2 * SCALAR_SIZE> ret{};
    if (!dash_p384_pt_to_raw(ret.data(), m_v)) return std::nullopt;
    return ret;
}

Point Point::Double() const
{
    Point ret;
    dash_p384_pt_double(ret.m_v, m_v);
    return ret;
}

Point Point::Negate() const
{
    Point ret;
    dash_p384_pt_neg(ret.m_v, m_v);
    return ret;
}

Point Point::Mul(const Scalar& k) const
{
    Point ret;
    dash_p384_pt_mul(ret.m_v, k.Limbs(), m_v);
    return ret;
}

Point Point::MulGen(const Scalar& k)
{
    Point ret;
    dash_p384_pt_mul_gen(ret.m_v, k.Limbs());
    return ret;
}

Point operator+(const Point& a, const Point& b)
{
    Point ret;
    dash_p384_pt_add(ret.m_v, a.m_v, b.m_v);
    return ret;
}

std::string Point::ToString() const { return HexStr(ToCompressed()); }

namespace {
constexpr int WNAF_WIDTH{5};
constexpr size_t WNAF_TABLE{size_t{1} << (WNAF_WIDTH - 2)};
constexpr size_t WNAF_MAX_LEN{385};

/** Width-5 non-adjacent form, least significant digit first. Returns the number of digits used. */
size_t ComputeWnaf(const Scalar& k, std::array<int8_t, WNAF_MAX_LEN>& naf)
{
    uint64_t v[7]{};
    std::memcpy(v, k.Limbs(), 6 * sizeof(uint64_t));
    naf.fill(0);
    size_t len{0};
    const auto is_zero = [&] { return (v[0] | v[1] | v[2] | v[3] | v[4] | v[5] | v[6]) == 0; };
    for (size_t pos{0}; !is_zero(); ++pos) {
        assert(pos < WNAF_MAX_LEN);
        if (v[0] & 1) {
            int digit{static_cast<int>(v[0] & ((1U << WNAF_WIDTH) - 1))};
            if (digit >= (1 << (WNAF_WIDTH - 1))) digit -= 1 << WNAF_WIDTH;
            naf[pos] = static_cast<int8_t>(digit);
            len = pos + 1;
            if (digit > 0) {
                // The low bits equal digit, so this cannot borrow.
                v[0] -= static_cast<uint64_t>(digit);
            } else {
                uint64_t carry{static_cast<uint64_t>(-digit)};
                for (size_t i{0}; i < 7 && carry != 0; ++i) {
                    const uint64_t sum{v[i] + carry};
                    carry = sum < v[i] ? 1 : 0;
                    v[i] = sum;
                }
            }
        }
        for (size_t i{0}; i < 6; ++i) v[i] = (v[i] >> 1) | (v[i + 1] << 63);
        v[6] >>= 1;
    }
    memory_cleanse(v, sizeof(v));
    return len;
}
} // namespace

Point MultiMulVartime(Span<const Scalar> scalars, Span<const Point> points)
{
    assert(scalars.size() == points.size());

    struct Term {
        std::array<int8_t, WNAF_MAX_LEN> naf;
        std::array<Point, WNAF_TABLE> odd_multiples;
    };
    std::vector<Term> terms;
    terms.reserve(points.size());
    size_t max_len{0};
    for (size_t i{0}; i < points.size(); ++i) {
        if (scalars[i].IsZero() || points[i].IsIdentity()) continue;
        Term& term{terms.emplace_back()};
        max_len = std::max(max_len, ComputeWnaf(scalars[i], term.naf));
        term.odd_multiples[0] = points[i];
        const Point twice{points[i].Double()};
        for (size_t j{1}; j < WNAF_TABLE; ++j) term.odd_multiples[j] = term.odd_multiples[j - 1] + twice;
    }

    Point acc;
    for (size_t bit{max_len}; bit-- > 0;) {
        acc = acc.Double();
        for (const Term& term : terms) {
            const int digit{term.naf[bit]};
            if (digit > 0) {
                acc = acc + term.odd_multiples[(digit - 1) / 2];
            } else if (digit < 0) {
                acc = acc - term.odd_multiples[(-digit - 1) / 2];
            }
        }
    }
    return acc;
}

FixedBaseTable::FixedBaseTable(const Point& base)
{
    m_table.resize(WINDOWS * ROW);
    Point window_base{base};
    for (size_t w{0}; w < WINDOWS; ++w) {
        Point* row{&m_table[w * ROW]};
        row[0] = window_base;
        for (size_t j{1}; j < ROW; ++j) row[j] = row[j - 1] + window_base;
        if (w + 1 < WINDOWS) {
            for (size_t i{0}; i < WINDOW_BITS; ++i) window_base = window_base.Double();
        }
    }
}

Point FixedBaseTable::MulVartime(const Scalar& k) const
{
    const uint64_t* limbs{k.Limbs()};
    Point acc;
    for (size_t w{0}; w < WINDOWS; ++w) {
        const size_t bit{w * WINDOW_BITS};
        const size_t digit{static_cast<size_t>((limbs[bit / 64] >> (bit % 64)) & ROW)};
        if (digit != 0) acc = acc + m_table[w * ROW + digit - 1];
    }
    return acc;
}

const FixedBaseTable& FixedBaseTable::Generator()
{
    static const FixedBaseTable table{Point::Generator()};
    return table;
}

void ExpandMessageXmdSha384(Span<const uint8_t> msg, Span<const uint8_t> dst, Span<uint8_t> out)
{
    constexpr size_t B_IN_BYTES{CSHA384::OUTPUT_SIZE};
    constexpr size_t S_IN_BYTES{128};
    const size_t ell{(out.size() + B_IN_BYTES - 1) / B_IN_BYTES};
    assert(ell <= 255 && out.size() <= 65535 && dst.size() <= 255);

    const uint8_t dst_len{static_cast<uint8_t>(dst.size())};
    const uint8_t z_pad[S_IN_BYTES]{};
    const uint8_t l_i_b_str[2]{static_cast<uint8_t>(out.size() >> 8), static_cast<uint8_t>(out.size() & 0xff)};
    const uint8_t zero{0};

    uint8_t b_0[B_IN_BYTES];
    CSHA384()
        .Write(z_pad, sizeof(z_pad))
        .Write(msg.data(), msg.size())
        .Write(l_i_b_str, sizeof(l_i_b_str))
        .Write(&zero, 1)
        .Write(dst.data(), dst.size())
        .Write(&dst_len, 1)
        .Finalize(b_0);

    uint8_t b_i[B_IN_BYTES];
    uint8_t mixed[B_IN_BYTES];
    size_t written{0};
    for (size_t i{1}; i <= ell; ++i) {
        for (size_t j{0}; j < B_IN_BYTES; ++j) mixed[j] = i == 1 ? b_0[j] : b_0[j] ^ b_i[j];
        const uint8_t index{static_cast<uint8_t>(i)};
        CSHA384().Write(mixed, sizeof(mixed)).Write(&index, 1).Write(dst.data(), dst.size()).Write(&dst_len, 1).Finalize(b_i);
        const size_t take{std::min(B_IN_BYTES, out.size() - written)};
        std::memcpy(out.data() + written, b_i, take);
        written += take;
    }
}

namespace {
struct Fe {
    dash_p384_fe v;
};

Fe FeFromUint(uint64_t value)
{
    uint8_t bytes[SCALAR_SIZE]{};
    for (size_t i{0}; i < 8; ++i) bytes[SCALAR_SIZE - 1 - i] = static_cast<uint8_t>(value >> (8 * i));
    Fe ret;
    const bool ok{dash_p384_fe_from_bytes(ret.v, bytes) != 0};
    assert(ok);
    return ret;
}

Fe operator+(const Fe& a, const Fe& b) { Fe r; dash_p384_fe_add(r.v, a.v, b.v); return r; }
Fe operator-(const Fe& a, const Fe& b) { Fe r; dash_p384_fe_sub(r.v, a.v, b.v); return r; }
Fe operator*(const Fe& a, const Fe& b) { Fe r; dash_p384_fe_mul(r.v, a.v, b.v); return r; }
Fe Inv(const Fe& a) { Fe r; dash_p384_fe_inv(r.v, a.v); return r; }

/** Constants of the simplified SWU map for P-384 (RFC 9380 section 8.3): A = -3, B, Z = -12. */
struct SswuConstants {
    Fe zero, one, a, b, z, minus_b_over_a, b_over_za;
    SswuConstants()
    {
        zero = FeFromUint(0);
        one = FeFromUint(1);
        a = zero - FeFromUint(3);
        dash_p384_fe_curve_b(b.v);
        z = zero - FeFromUint(12);
        minus_b_over_a = (zero - b) * Inv(a);
        b_over_za = b * Inv(z * a);
    }
};

const SswuConstants& Sswu()
{
    static const SswuConstants constants;
    return constants;
}

Fe CurveRhs(const Fe& x)
{
    const SswuConstants& c{Sswu()};
    return x * x * x + c.a * x + c.b;
}

/** map_to_curve_simple_swu of RFC 9380 section 6.6.2. Variable time: the inputs are public. */
Point MapToCurveSswu(const Fe& u)
{
    const SswuConstants& c{Sswu()};
    const Fe u2{u * u};
    const Fe zu2{c.z * u2};
    const Fe tv1{Inv(zu2 * zu2 + zu2)};
    const Fe x1{dash_p384_fe_is_zero(tv1.v) ? c.b_over_za : c.minus_b_over_a * (c.one + tv1)};
    const Fe gx1{CurveRhs(x1)};
    Fe x{x1};
    Fe y;
    if (!dash_p384_fe_sqrt(y.v, gx1.v)) {
        x = zu2 * x1;
        const Fe gx2{CurveRhs(x)};
        const bool is_square{dash_p384_fe_sqrt(y.v, gx2.v) != 0};
        // Z is a non-square, so exactly one of gx1 and gx2 is a square.
        assert(is_square);
    }
    if (dash_p384_fe_is_odd(u.v) != dash_p384_fe_is_odd(y.v)) y = c.zero - y;
    Point ret;
    const bool on_curve{dash_p384_pt_from_affine(ret.Limbs(), x.v, y.v) != 0};
    assert(on_curve);
    return ret;
}

std::array<Fe, 2> HashToField(Span<const uint8_t> msg, Span<const uint8_t> dst)
{
    std::array<uint8_t, 2 * WIDE_SIZE> uniform;
    ExpandMessageXmdSha384(msg, dst, uniform);
    std::array<Fe, 2> u;
    dash_p384_fe_from_bytes_wide(u[0].v, uniform.data());
    dash_p384_fe_from_bytes_wide(u[1].v, uniform.data() + WIDE_SIZE);
    return u;
}
} // namespace

Point HashToCurve(Span<const uint8_t> msg, Span<const uint8_t> dst)
{
    const auto u{HashToField(msg, dst)};
    // The cofactor of P-384 is 1, so there is nothing to clear.
    return MapToCurveSswu(u[0]) + MapToCurveSswu(u[1]);
}

std::array<std::array<uint8_t, SCALAR_SIZE>, 2> HashToFieldForTest(Span<const uint8_t> msg, Span<const uint8_t> dst)
{
    const auto u{HashToField(msg, dst)};
    std::array<std::array<uint8_t, SCALAR_SIZE>, 2> ret;
    dash_p384_fe_to_bytes(ret[0].data(), u[0].v);
    dash_p384_fe_to_bytes(ret[1].data(), u[1].v);
    return ret;
}

} // namespace p384

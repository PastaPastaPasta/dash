// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TVRF_LAZY_H
#define BITCOIN_TVRF_LAZY_H

#include <hash.h>
#include <serialize.h>
#include <span.h>
#include <tvrf/tvrf.h>
#include <uint256.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <ios>
#include <optional>
#include <vector>

/**
 * The objects of the threshold VRF as they travel: bytes, in the encodings of tvrf.h.
 *
 * Reading a point decompresses it, which costs a square root in the field, and writing one
 * costs an inversion. A node reads far more of these objects than it verifies: it reads one to
 * find that it is already known, not asked for, of a quorum that is not active or too early,
 * and it reads the same one from its database and writes it to peers. So what a message, a
 * transaction or a database record holds is one of the types below. Reading one checks the
 * layout and copies the bytes, writing one copies them back, and a point is decompressed only
 * by Decode(), which a caller reaches when a verification is due.
 *
 * The encodings are canonical (a point or scalar has one encoding, the signer set has no bits
 * beyond its size), so the bytes of an object that decodes are the bytes the decoded object
 * would be written as, and a hash of them identifies the object.
 */
namespace tvrf {

/** A partial evaluation: PartialEval::SIZE bytes. */
struct LazyPartialEval {
    std::array<uint8_t, PartialEval::SIZE> bytes{};

    LazyPartialEval() = default;
    explicit LazyPartialEval(const PartialEval& eval)
    {
        const auto sigma{eval.sigma.ToCompressed()};
        const auto z{eval.z.ToBytes()};
        auto out{std::copy(sigma.begin(), sigma.end(), bytes.begin())};
        out = std::copy(eval.c.begin(), eval.c.end(), out);
        std::copy(z.begin(), z.end(), out);
    }

    static std::optional<PartialEval> Decode(Span<const uint8_t> bytes)
    {
        if (bytes.size() != PartialEval::SIZE) return std::nullopt;
        const auto sigma{Point::FromCompressed(bytes.first(p384::POINT_SIZE))};
        const auto z{Scalar::FromBytes(bytes.last(p384::SCALAR_SIZE))};
        if (!sigma || !z) return std::nullopt;
        PartialEval eval;
        eval.sigma = *sigma;
        std::copy_n(bytes.begin() + p384::POINT_SIZE, CHALLENGE_SIZE, eval.c.begin());
        eval.z = *z;
        return eval;
    }
    /** Nothing if the point or the scalar is not a valid encoding. */
    std::optional<PartialEval> Decode() const { return Decode(bytes); }

    SERIALIZE_METHODS(LazyPartialEval, obj) { READWRITE(Span{obj.bytes}); }

    friend bool operator==(const LazyPartialEval& a, const LazyPartialEval& b) { return a.bytes == b.bytes; }
};

/**
 * A certificate, serialised as tvrf::Certificate is: the signer set, then one partial
 * evaluation per signer. The signer set is read, since everything that is checked before the
 * evaluations are verified is a question about it; the evaluations stay bytes.
 */
class LazyCertificate
{
public:
    std::vector<bool> signers;
    //! PartialEval::SIZE bytes per signer, in ascending member order
    std::vector<uint8_t> evals;

    LazyCertificate() = default;
    explicit LazyCertificate(const Certificate& cert) : signers{cert.signers}
    {
        evals.reserve(cert.evals.size() * PartialEval::SIZE);
        for (const auto& eval : cert.evals) {
            const LazyPartialEval lazy{eval};
            evals.insert(evals.end(), lazy.bytes.begin(), lazy.bytes.end());
        }
    }

    bool IsNull() const { return signers.empty() && evals.empty(); }
    size_t CountSigners() const { return evals.size() / PartialEval::SIZE; }
    /** Whether it has the layout of a certificate of a quorum of `members` with this threshold. */
    bool HasShape(size_t members, size_t threshold) const
    {
        return signers.size() == members && CountSigners() == threshold;
    }
    /** Member index of each evaluation, in order. */
    std::vector<uint16_t> SignerIndexes() const
    {
        std::vector<uint16_t> indexes;
        indexes.reserve(CountSigners());
        for (size_t i{0}; i < signers.size(); ++i) {
            if (signers[i]) indexes.push_back(static_cast<uint16_t>(i));
        }
        return indexes;
    }
    /** The bytes of the evaluation at `position`, which must be below CountSigners(). */
    Span<const uint8_t> EvalBytes(size_t position) const
    {
        return Span{evals}.subspan(position * PartialEval::SIZE, PartialEval::SIZE);
    }
    /** The evaluation at `position`. Nothing if its point or scalar is not a valid encoding. */
    std::optional<PartialEval> DecodeEval(size_t position) const { return LazyPartialEval::Decode(EvalBytes(position)); }
    /** Nothing if an evaluation does not decode. */
    std::optional<Certificate> Decode() const
    {
        Certificate cert;
        cert.signers = signers;
        cert.evals.reserve(CountSigners());
        for (size_t i{0}; i < CountSigners(); ++i) {
            const auto eval{DecodeEval(i)};
            if (!eval) return std::nullopt;
            cert.evals.push_back(*eval);
        }
        return cert;
    }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        WriteCompactSize(s, signers.size());
        std::vector<uint8_t> bits((signers.size() + 7) / 8);
        for (size_t i{0}; i < signers.size(); ++i) {
            if (signers[i]) bits[i / 8] |= uint8_t(1U << (i % 8));
        }
        s << Span{bits} << Span{evals};
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        const uint64_t size{ReadCompactSize(s)};
        if (size > MAX_MEMBERS) throw std::ios_base::failure("tvrf certificate: signer set too large");
        std::vector<uint8_t> bits((size + 7) / 8);
        s >> Span{bits};
        signers.assign(size, false);
        size_t count{0};
        for (size_t i{0}; i < bits.size() * 8; ++i) {
            if (!(bits[i / 8] & (1U << (i % 8)))) continue;
            if (i >= size) throw std::ios_base::failure("tvrf certificate: bits set beyond the signer set");
            signers[i] = true;
            ++count;
        }
        evals.assign(count * PartialEval::SIZE, 0);
        s >> Span{evals};
    }

    friend bool operator==(const LazyCertificate& a, const LazyCertificate& b)
    {
        return a.signers == b.signers && a.evals == b.evals;
    }
};

/** A vector of points, serialised as std::vector<Point> is: a verification vector. */
class LazyPoints
{
    //! p384::POINT_SIZE bytes per point
    std::vector<uint8_t> m_bytes;

public:
    LazyPoints() = default;
    explicit LazyPoints(Span<const Point> points)
    {
        m_bytes.reserve(points.size() * p384::POINT_SIZE);
        for (const Point& point : points) {
            const auto compressed{point.ToCompressed()};
            m_bytes.insert(m_bytes.end(), compressed.begin(), compressed.end());
        }
    }

    size_t size() const { return m_bytes.size() / p384::POINT_SIZE; }
    bool empty() const { return m_bytes.empty(); }
    /** The bytes of the point at `position`, which must be below size(). */
    Span<const uint8_t> PointBytes(size_t position) const
    {
        return Span{m_bytes}.subspan(position * p384::POINT_SIZE, p384::POINT_SIZE);
    }
    /** Equal to HashVerificationVector() of the decoded vector. */
    uint256 Hash() const
    {
        HashWriter hw{};
        hw << *this;
        return hw.GetHash();
    }
    /** Nothing if a point is not a valid encoding. */
    std::optional<std::vector<Point>> Decode() const
    {
        std::vector<Point> points;
        points.reserve(size());
        for (size_t i{0}; i < size(); ++i) {
            const auto point{Point::FromCompressed(PointBytes(i))};
            if (!point) return std::nullopt;
            points.push_back(*point);
        }
        return points;
    }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        WriteCompactSize(s, size());
        s << Span{m_bytes};
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        const uint64_t count{ReadCompactSize(s)};
        if (count > MAX_MEMBERS) throw std::ios_base::failure("tvrf points: too many");
        m_bytes.assign(count * p384::POINT_SIZE, 0);
        s >> Span{m_bytes};
    }

    friend bool operator==(const LazyPoints& a, const LazyPoints& b) { return a.m_bytes == b.m_bytes; }
};

} // namespace tvrf

#endif // BITCOIN_TVRF_LAZY_H

// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_COMMITMENT_H
#define BITCOIN_LLMQ_COMMITMENT_H

#include <bls/bls.h>
#include <llmq/p384_cert.h>
#include <llmq/params.h>
#include <llmq/types.h>
#include <tvrf/opkey.h>
#include <tvrf/lazy.h>
#include <util/helpers.h>
#include <util/std23.h>

#include <primitives/transaction.h>
#include <util/strencodings.h>

#include <gsl/pointers.h>
#include <univalue.h>

#include <algorithm>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <vector>

class CBlockIndex;
class CDeterministicMNManager;
class ChainstateManager;
class TxValidationState;
template <typename T>
class CCheckQueueControl;
struct RPCResult;
namespace llmq {
class CQuorumSnapshotManager;
struct UtilParameters;
namespace utils {
struct BlsCheck;
} // namespace utils
} // namespace llmq

namespace llmq {
// This message is an aggregation of all received premature commitments and only valid if
// enough (>=threshold) premature commitments were aggregated
// This is mined on-chain as part of TRANSACTION_QUORUM_COMMITMENT
class CFinalCommitment
{
public:
    static constexpr uint16_t LEGACY_BLS_NON_INDEXED_QUORUM_VERSION = 1;
    static constexpr uint16_t LEGACY_BLS_INDEXED_QUORUM_VERSION = 2;
    static constexpr uint16_t BASIC_BLS_NON_INDEXED_QUORUM_VERSION = 3;
    static constexpr uint16_t BASIC_BLS_INDEXED_QUORUM_VERSION = 4;
    //! Commitments of quorums that sign with the P-384 threshold VRF
    static constexpr uint16_t P384_NON_INDEXED_QUORUM_VERSION = 5;
    static constexpr uint16_t P384_INDEXED_QUORUM_VERSION = 6;

    uint16_t nVersion{LEGACY_BLS_NON_INDEXED_QUORUM_VERSION};
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    int16_t quorumIndex{0};
    std::vector<bool> signers;
    std::vector<bool> validMembers;

    CBLSPublicKey quorumPublicKey;
    uint256 quorumVvecHash;

    CBLSSignature quorumSig; // recovered threshold sig of blockHash+validMembers+pubKeyHash+vvecHash
    CBLSSignature membersSig; // aggregated member sig of blockHash+validMembers+pubKeyHash+vvecHash

    // A P-384 commitment carries the following three in place of quorumPublicKey, quorumSig and
    // membersSig. Every verifier of the quorum's signatures needs the members' public shares, so
    // the verification vector they derive from is on chain. Its first element is the quorum public
    // key, and quorumVvecHash is its hash, computed when the commitment is read.
    tvrf::LazyPoints p384Vvec;
    //! Certificate of the quorum over the commitment hash: threshold members hold working shares
    tvrf::LazyCertificate p384QuorumCert;
    //! One ECDSA signature over the commitment hash per signer, in member order
    std::vector<tvrf::EcdsaSig> p384MembersSigs;

public:
    CFinalCommitment() = default;
    CFinalCommitment(const Consensus::LLMQParams& params, const uint256& _quorumHash);

    int CountSigners() const
    {
        return int(std::count(signers.begin(), signers.end(), true));
    }
    int CountValidMembers() const
    {
        return int(std::count(validMembers.begin(), validMembers.end(), true));
    }

    //! A P-384 commitment is verified here and now; the queue and the scheme are for BLS commitments.
    bool VerifySignatureAsync(const llmq::UtilParameters& util_params,
                              CCheckQueueControl<utils::BlsCheck>* queue_control, BLSScheme scheme,
                              P384CommitmentWork* p384_work = nullptr) const;
    //! The members' signatures and the quorum certificate of a P-384 commitment. `work` is
    //! added to by what was verified for the first time and passed.
    bool VerifyP384Signatures(const llmq::UtilParameters& util_params, P384CommitmentWork* work = nullptr) const;
    /**
     * What VerifyP384Signatures would verify for the first time, found by looking it up. Nothing
     * if the commitment has not the layout of a P-384 commitment of its quorum, or a signer has
     * no P-384 key.
     */
    std::optional<P384CommitmentWork> UnverifiedP384Work(const llmq::UtilParameters& util_params,
                                                         const P384CommitmentWork* spent = nullptr) const;
    /**
     * Whether every point and scalar of the vector and the certificate of a P-384 commitment
     * is a valid encoding. They are read as bytes, and verifying the signatures decodes them;
     * this is for a commitment whose signatures are not verified, which must not be accepted
     * with a vector that is none.
     */
    bool P384FormsDecode() const;
    //! std::nullopt skips signature verification; a value verifies signatures under that scheme.
    bool Verify(const llmq::UtilParameters& util_params, std::optional<BLSScheme> sig_scheme,
                P384CommitmentWork* p384_work = nullptr) const;
    bool VerifyNull() const;
    bool VerifySizes(const Consensus::LLMQParams& params) const;

    //! Legacy iff nVersion is one of the two legacy-BLS commitment versions.
    [[nodiscard]] constexpr BLSScheme GetBLSScheme() const
    {
        return nVersion == LEGACY_BLS_NON_INDEXED_QUORUM_VERSION || nVersion == LEGACY_BLS_INDEXED_QUORUM_VERSION
                   ? BLSScheme::Legacy // NOLINT(bls-legacy-scheme)
                   : BLSScheme::Basic;
    }

    [[nodiscard]] static constexpr uint16_t GetVersion(const bool is_rotation_enabled, const bool is_basic_scheme_active)
    {
        if (is_rotation_enabled)
            return is_basic_scheme_active ? BASIC_BLS_INDEXED_QUORUM_VERSION : LEGACY_BLS_INDEXED_QUORUM_VERSION;
        else
            return is_basic_scheme_active ? BASIC_BLS_NON_INDEXED_QUORUM_VERSION : LEGACY_BLS_NON_INDEXED_QUORUM_VERSION;
    }

    //! The commitment version of a quorum type: the P-384 versions for P-384 types, else as above.
    [[nodiscard]] static constexpr uint16_t GetVersion(const Consensus::LLMQType type, const bool is_rotation_enabled,
                                                       const bool is_basic_scheme_active)
    {
        if (Consensus::IsLLMQTypeP384(type)) {
            return is_rotation_enabled ? P384_INDEXED_QUORUM_VERSION : P384_NON_INDEXED_QUORUM_VERSION;
        }
        return GetVersion(is_rotation_enabled, is_basic_scheme_active);
    }

    //! Where the P-384 deployment cannot activate, versions 5 and 6 are unknown versions
    [[nodiscard]] bool IsP384() const
    {
        return (nVersion == P384_NON_INDEXED_QUORUM_VERSION || nVersion == P384_INDEXED_QUORUM_VERSION) &&
               Consensus::P384Possible();
    }
    [[nodiscard]] bool IsIndexed() const
    {
        return nVersion == LEGACY_BLS_INDEXED_QUORUM_VERSION || nVersion == BASIC_BLS_INDEXED_QUORUM_VERSION ||
               (nVersion == P384_INDEXED_QUORUM_VERSION && Consensus::P384Possible());
    }
    //! The quorum public key in hex, whichever scheme the quorum uses. Empty for a null commitment.
    [[nodiscard]] std::string QuorumPublicKeyString() const
    {
        if (IsP384()) return p384Vvec.empty() ? std::string{} : HexStr(p384Vvec.PointBytes(0));
        return quorumPublicKey.ToString(GetBLSScheme());
    }

public:

    SERIALIZE_METHODS(CFinalCommitment, obj)
    {
        READWRITE(
                obj.nVersion,
                obj.llmqType,
                obj.quorumHash
        );
        if (obj.IsIndexed()) {
            READWRITE(
                    obj.quorumIndex
            );
        }
        if (obj.IsP384()) {
            READWRITE(DYNBITSET(obj.signers), DYNBITSET(obj.validMembers),
                      obj.p384Vvec, obj.p384QuorumCert,
                      LIMITED_VECTOR(obj.p384MembersSigs, Consensus::MAX_LLMQ_SIZE));
            SER_READ(obj, obj.quorumVvecHash = obj.p384Vvec.empty() ? uint256{} : obj.p384Vvec.Hash());
            return;
        }
        READWRITE(DYNBITSET(obj.signers), DYNBITSET(obj.validMembers),
                  BLSEncoded(const_cast<CBLSPublicKey&>(obj.quorumPublicKey), obj.GetBLSScheme()), obj.quorumVvecHash,
                  BLSEncoded(const_cast<CBLSSignature&>(obj.quorumSig), obj.GetBLSScheme()),
                  BLSEncoded(const_cast<CBLSSignature&>(obj.membersSig), obj.GetBLSScheme()));
    }

public:
    bool IsNull() const
    {
        if (std::count(signers.begin(), signers.end(), true) ||
            std::count(validMembers.begin(), validMembers.end(), true)) {
            return false;
        }
        if (quorumPublicKey.IsValid() ||
            !quorumVvecHash.IsNull() ||
            membersSig.IsValid() ||
            quorumSig.IsValid()) {
            return false;
        }
        if (!p384Vvec.empty() || !p384QuorumCert.IsNull() ||
            !p384MembersSigs.empty()) {
            return false;
        }
        return true;
    }

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson() const;

private:
    bool HasP384Layout(const llmq::UtilParameters& util_params) const;
    //! The signature of each signer with the key it is checked against. Nothing if a signer has no key.
    std::optional<std::vector<P384MemberSig>> P384SignerSigs(const llmq::UtilParameters& util_params) const;
    static std::string BitsVectorToHexStr(const std::vector<bool>& vBits)
    {
        std::vector<uint8_t> vBytes((vBits.size() + 7) / 8);
        for (const auto i : util::irange(vBits.size())) {
            vBytes[i / 8] |= vBits[i] << (i % 8);
        }
        return HexStr(vBytes);
    }
};

class CFinalCommitmentTxPayload
{
public:
    static constexpr auto SPECIALTX_TYPE = TRANSACTION_QUORUM_COMMITMENT;
    static constexpr uint16_t CURRENT_VERSION = 1;
public:
    uint16_t nVersion{CURRENT_VERSION};
    uint32_t nHeight{std::numeric_limits<uint32_t>::max()};
    CFinalCommitment commitment;

public:
    SERIALIZE_METHODS(CFinalCommitmentTxPayload, obj)
    {
        READWRITE(obj.nVersion, obj.nHeight, obj.commitment);
    }

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson() const;
};

bool CheckLLMQCommitment(const llmq::UtilParameters& util_params, const CFinalCommitmentTxPayload& qcTx, TxValidationState& state);

uint256 BuildCommitmentHash(Consensus::LLMQType llmqType, const uint256& blockHash, const std::vector<bool>& validMembers,
                            const CBLSPublicKey& pubKey, const uint256& vvecHash, BLSScheme pubkey_scheme);

/** The commitment hash of a P-384 quorum: as above with the 49-byte P-384 quorum public key. */
uint256 BuildP384CommitmentHash(Consensus::LLMQType llmqType, const uint256& blockHash, const std::vector<bool>& validMembers,
                                const p384::Point& pubKey, const uint256& vvecHash);
/** The same from the key's 49 bytes. */
uint256 BuildP384CommitmentHash(Consensus::LLMQType llmqType, const uint256& blockHash, const std::vector<bool>& validMembers,
                                Span<const uint8_t> pubkey_bytes, const uint256& vvecHash);

} // namespace llmq

#endif // BITCOIN_LLMQ_COMMITMENT_H

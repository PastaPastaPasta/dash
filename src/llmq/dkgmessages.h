// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_DKGMESSAGES_H
#define BITCOIN_LLMQ_DKGMESSAGES_H

#include <llmq/commitment.h>

#include <bls/bls_ies.h>
#include <tvrf/opkey.h>
#include <tvrf/tvrf.h>
#include <hash.h>
#include <serialize.h>
#include <util/std23.h>

#include <algorithm>
#include <memory>
#include <vector>

namespace llmq {
class CDKGContribution
{
public:
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    uint256 proTxHash;
    BLSVerificationVectorPtr vvec;
    std::shared_ptr<CBLSIESMultiRecipientObjects<CBLSSecretKey>> contributions;
    CBLSSignature sig;

    // A P-384 quorum type uses the following in place of vvec, contributions and sig.
    std::shared_ptr<const std::vector<p384::Point>> p384Vvec;
    //! ECDSA signature by the constant term of the dealt polynomial (p384Vvec[0]) over
    //! GetP384PopHash(): the dealer knows the secret it contributes, and dealt it as itself.
    tvrf::EcdsaSig p384Pop;
    std::shared_ptr<const tvrf::EncryptedShares> p384Shares;
    //! ECDSA signature by the member's P-384 operator key
    tvrf::EcdsaSig p384Sig;

public:
    [[nodiscard]] bool IsP384() const { return Consensus::IsLLMQTypeP384(llmqType); }

    template <typename Stream>
    inline void SerializeWithoutSig(Stream& s) const
    {
        s << std23::to_underlying(llmqType);
        s << quorumHash;
        s << proTxHash;
        if (IsP384()) {
            s << (p384Vvec ? *p384Vvec : std::vector<p384::Point>{});
            s << p384Pop;
            s << (p384Shares ? *p384Shares : tvrf::EncryptedShares{});
            return;
        }
        s << *vvec;
        s << *contributions;
    }
    template <typename Stream>
    inline void Serialize(Stream& s) const
    {
        SerializeWithoutSig(s);
        if (IsP384()) {
            s << p384Sig;
            return;
        }
        s << sig;
    }
    template <typename Stream>
    inline void Unserialize(Stream& s)
    {
        s >> llmqType;
        s >> quorumHash;
        s >> proTxHash;
        if (IsP384()) {
            std::vector<p384::Point> p384_vvec;
            tvrf::EncryptedShares p384_shares;
            s >> LIMITED_VECTOR(p384_vvec, Consensus::MAX_LLMQ_SIZE);
            s >> p384Pop;
            s >> p384_shares;
            s >> p384Sig;
            p384Vvec = std::make_shared<const std::vector<p384::Point>>(std::move(p384_vvec));
            p384Shares = std::make_shared<const tvrf::EncryptedShares>(std::move(p384_shares));
            return;
        }

        std::vector<CBLSPublicKey> tmp1;
        CBLSIESMultiRecipientObjects<CBLSSecretKey> tmp2;
        for (uint64_t i = 0, size = ReadCompactSize(s); i < size; i++) {
            s >> tmp1.emplace_back();
        }
        s >> tmp2;
        s >> sig;

        vvec = std::make_shared<std::vector<CBLSPublicKey>>(std::move(tmp1));
        contributions = std::make_shared<CBLSIESMultiRecipientObjects<CBLSSecretKey>>(std::move(tmp2));
    }

    [[nodiscard]] uint256 GetSignHash() const
    {
        HashWriter hw{};
        SerializeWithoutSig(hw);
        if (!IsP384()) hw << CBLSSignature();
        return hw.GetHash();
    }

    //! What the constant term of a P-384 contribution signs.
    [[nodiscard]] static uint256 GetP384PopHash(Consensus::LLMQType llmq_type, const uint256& quorum_hash,
                                                const uint256& pro_tx_hash, const uint256& vvec_hash)
    {
        return (HashWriter{} << std::string{"p384-dkg-pop"} << llmq_type << quorum_hash << pro_tx_hash << vvec_hash).GetHash();
    }
    //! Binds the encryption of a P-384 contribution's shares to the quorum and the dealer.
    [[nodiscard]] static uint256 GetP384ShareContext(Consensus::LLMQType llmq_type, const uint256& quorum_hash,
                                                     const uint256& pro_tx_hash)
    {
        return (HashWriter{} << std::string{"p384-dkg-share"} << llmq_type << quorum_hash << pro_tx_hash).GetHash();
    }
};

class CDKGComplaint
{
public:
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    uint256 proTxHash;
    std::vector<bool> badMembers;
    std::vector<bool> complainForMembers;
    CBLSSignature sig;
    //! Replaces sig for a P-384 quorum type
    tvrf::EcdsaSig p384Sig;

public:
    CDKGComplaint() = default;
    explicit CDKGComplaint(const Consensus::LLMQParams& params) :
            badMembers(static_cast<size_t>(params.size)), complainForMembers(static_cast<size_t>(params.size)) {};

    [[nodiscard]] bool IsP384() const { return Consensus::IsLLMQTypeP384(llmqType); }

    SERIALIZE_METHODS(CDKGComplaint, obj)
    {
        READWRITE(
                obj.llmqType,
                obj.quorumHash,
                obj.proTxHash,
                DYNBITSET(obj.badMembers),
                DYNBITSET(obj.complainForMembers)
                );
        if (obj.IsP384()) {
            READWRITE(obj.p384Sig);
        } else {
            READWRITE(obj.sig);
        }
    }

    [[nodiscard]] uint256 GetSignHash() const
    {
        CDKGComplaint tmp(*this);
        tmp.sig = CBLSSignature();
        tmp.p384Sig = tvrf::EcdsaSig{};
        return ::SerializeHash(tmp);
    }
};

class CDKGJustification
{
public:
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    uint256 proTxHash;
    struct Contribution {
        uint32_t index{0};
        CBLSSecretKey key;
        SERIALIZE_METHODS(Contribution, obj)
        {
            READWRITE(obj.index, obj.key);
        }
    };
    std::vector<Contribution> contributions;
    CBLSSignature sig;

    // A P-384 quorum type uses the following in place of contributions and sig.
    struct P384Contribution {
        uint32_t index{0};
        p384::Scalar share;
        SERIALIZE_METHODS(P384Contribution, obj)
        {
            READWRITE(obj.index, obj.share);
        }
    };
    std::vector<P384Contribution> p384Contributions;
    tvrf::EcdsaSig p384Sig;

public:
    [[nodiscard]] bool IsP384() const { return Consensus::IsLLMQTypeP384(llmqType); }

    SERIALIZE_METHODS(CDKGJustification, obj)
    {
        READWRITE(obj.llmqType, obj.quorumHash, obj.proTxHash);
        if (obj.IsP384()) {
            READWRITE(LIMITED_VECTOR(obj.p384Contributions, Consensus::MAX_LLMQ_SIZE), obj.p384Sig);
        } else {
            READWRITE(obj.contributions, obj.sig);
        }
    }

    [[nodiscard]] uint256 GetSignHash() const
    {
        CDKGJustification tmp(*this);
        tmp.sig = CBLSSignature();
        tmp.p384Sig = tvrf::EcdsaSig{};
        return ::SerializeHash(tmp);
    }
};

// each member commits to a single set of valid members with this message
// then each node aggregate all received premature commitments
// into a single CFinalCommitment, which is only valid if
// enough (>=minSize) premature commitments were aggregated
class CDKGPrematureCommitment
{
public:
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    uint256 proTxHash;
    std::vector<bool> validMembers;

    CBLSPublicKey quorumPublicKey;
    uint256 quorumVvecHash;

    CBLSSignature quorumSig; // threshold sig share of quorumHash+validMembers+pubKeyHash+vvecHash
    CBLSSignature sig; // single member sig of quorumHash+validMembers+pubKeyHash+vvecHash

    // A P-384 quorum type uses the following in place of quorumPublicKey, quorumSig and sig.
    p384::Point p384QuorumPublicKey;
    //! The member's partial evaluation of the quorum VRF on the commitment hash
    tvrf::PartialEval p384QuorumSig;
    //! ECDSA signature by the member's P-384 operator key over the commitment hash
    tvrf::EcdsaSig p384Sig;

public:
    [[nodiscard]] bool IsP384() const { return Consensus::IsLLMQTypeP384(llmqType); }

    CDKGPrematureCommitment() = default;
    explicit CDKGPrematureCommitment(const Consensus::LLMQParams& params) :
            validMembers(static_cast<size_t>(params.size)) {};

    [[nodiscard]] int CountValidMembers() const
    {
        return int(std::count(validMembers.begin(), validMembers.end(), true));
    }

public:
    SERIALIZE_METHODS(CDKGPrematureCommitment, obj)
    {
        READWRITE(
                obj.llmqType,
                obj.quorumHash,
                obj.proTxHash,
                DYNBITSET(obj.validMembers)
                );
        if (obj.IsP384()) {
            READWRITE(obj.p384QuorumPublicKey, obj.quorumVvecHash, obj.p384QuorumSig, obj.p384Sig);
        } else {
            READWRITE(obj.quorumPublicKey, obj.quorumVvecHash, obj.quorumSig, obj.sig);
        }
    }

    [[nodiscard]] uint256 GetSignHash() const
    {
        if (IsP384()) {
            return BuildP384CommitmentHash(llmqType, quorumHash, validMembers, p384QuorumPublicKey, quorumVvecHash);
        }
        return BuildCommitmentHash(llmqType, quorumHash, validMembers, quorumPublicKey, quorumVvecHash, BLSScheme::Basic);
    }
};
} // namespace llmq

#endif // BITCOIN_LLMQ_DKGMESSAGES_H

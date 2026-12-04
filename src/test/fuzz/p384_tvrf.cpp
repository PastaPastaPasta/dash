// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls_worker.h>
#include <chain.h>
#include <chainlock/chainlock.h>
#include <chainparams.h>
#include <evo/deterministicmns.h>
#include <evo/assetlocktx.h>
#include <evo/cbtx.h>
#include <evo/mnhftx.h>
#include <evo/providertx.h>
#include <instantsend/lock.h>
#include <llmq/commitment.h>
#include <llmq/dkgmessages.h>
#include <llmq/net_dkg.h>
#include <llmq/net_signing.h>
#include <llmq/p384_cert.h>
#include <llmq/params.h>
#include <llmq/quorums.h>
#include <llmq/signing.h>
#include <llmq/signing_shares.h>
#include <p384/p384.h>
#include <protocol.h>
#include <streams.h>
#include <tvrf/lazy.h>
#include <tvrf/opkey.h>
#include <tvrf/tvrf.h>
#include <util/chaintype.h>

#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <memory>
#include <numeric>
#include <optional>
#include <utility>
#include <vector>

namespace {
//! A quorum per process, with the evaluation of one message by every member and the certificate
//! of its lowest members
struct FuzzQuorum {
    size_t threshold;
    size_t size;
    tvrf::Dealing dealing{tvrf::Deal(threshold, size)};
    tvrf::QuorumKey key{dealing.vvec, size};
    uint256 msg{uint256::ONE};
    tvrf::MessageContext ctx{msg};
    std::vector<tvrf::PartialEval> evals{AllEvals()};
    tvrf::PartialEval eval{evals[0]};
    tvrf::Certificate cert{CertificateOf(Lowest())};

    FuzzQuorum(size_t threshold_in, size_t size_in) : threshold{threshold_in}, size{size_in} {}

    //! The certificate of `threshold` distinct members
    tvrf::Certificate CertificateOf(const std::vector<uint16_t>& signers) const
    {
        std::vector<std::pair<uint16_t, tvrf::PartialEval>> signed_by;
        for (const uint16_t signer : signers) signed_by.emplace_back(signer, evals[signer]);
        return *tvrf::BuildCertificate(size, threshold, signed_by);
    }

private:
    std::vector<tvrf::PartialEval> AllEvals() const
    {
        std::vector<tvrf::PartialEval> all;
        for (size_t member{0}; member < size; ++member) {
            all.push_back(tvrf::Evaluate(dealing.shares[member], key.PublicShare(member), ctx));
        }
        return all;
    }
    std::vector<uint16_t> Lowest() const
    {
        std::vector<uint16_t> lowest(threshold);
        std::iota(lowest.begin(), lowest.end(), uint16_t{0});
        return lowest;
    }
};

//! 2 of 3
const FuzzQuorum& Quorum()
{
    static const FuzzQuorum quorum{2, 3};
    return quorum;
}

//! 45 of 60, the shape of a quorum that signs InstantSend locks
const FuzzQuorum& LargeQuorum()
{
    static const FuzzQuorum quorum{45, 60};
    return quorum;
}

//! Another dealing of each shape: what a second commitment for the same quorum hash would hold
const FuzzQuorum& OtherQuorum()
{
    static const FuzzQuorum quorum{2, 3};
    return quorum;
}

const FuzzQuorum& OtherLargeQuorum()
{
    static const FuzzQuorum quorum{45, 60};
    return quorum;
}

template <typename T>
std::vector<uint8_t> Ser(const T& obj)
{
    DataStream ss{};
    ss << obj;
    return {UCharCast(ss.data()), UCharCast(ss.data()) + ss.size()};
}

//! Read a T from all of the bytes, or nothing
template <typename T>
std::optional<T> Parse(Span<const uint8_t> bytes)
{
    try {
        DataStream ss{bytes};
        T obj;
        ss >> obj;
        if (!ss.empty()) return std::nullopt;
        return obj;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}

//! An encoding that parses is the only encoding of what it parsed to
template <typename T>
std::optional<T> ParseCanonical(Span<const uint8_t> bytes)
{
    auto obj{Parse<T>(bytes)};
    if (obj) {
        const auto again{Ser(*obj)};
        assert(std::ranges::equal(again, bytes));
    }
    return obj;
}

//! The shape of the largest P-384 quorum type, which every P-384 type's messages fit
Consensus::LLMQParams P384Params(FuzzedDataProvider& provider)
{
    Consensus::LLMQParams params{Consensus::available_llmqs.at(
        provider.ConsumeIntegralInRange<size_t>(0, Consensus::available_llmqs.size() - 1))};
    params.type = Consensus::LLMQType::LLMQ_P384_CHAINLOCKS;
    return params;
}
} // namespace

void initialize_p384_chain_params()
{
    // A chain on which the deployment can activate: elsewhere the P-384 wire forms are not read
    gArgs.ForceSetArg("-vbparams", "p384tvrf:0:999999999999");
    SelectParams(ChainType::REGTEST);
}

FUZZ_TARGET(p384_point_scalar)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const auto point_bytes{provider.ConsumeBytes<uint8_t>(p384::POINT_SIZE)};
    const auto scalar_bytes{provider.ConsumeBytes<uint8_t>(p384::SCALAR_SIZE)};

    const auto point{p384::Point::FromCompressed(point_bytes)};
    const auto scalar{p384::Scalar::FromBytes(scalar_bytes)};
    if (point) {
        assert(!point->IsIdentity());
        assert(std::ranges::equal(point->ToCompressed(), point_bytes));
    }
    if (scalar) {
        assert(std::ranges::equal(scalar->ToBytes(), scalar_bytes));
    }
    if (point && scalar) {
        // the constant-time and the variable-time multiplication agree, and a point can be undone
        const p384::Point product{point->Mul(*scalar)};
        assert(product == p384::MultiMulVartime(std::array{*scalar}, std::array{*point}));
        if (!scalar->IsZero()) assert(product.Mul(scalar->Inverse()) == *point);
        assert(p384::Point::MulGen(*scalar) == p384::FixedBaseTable::Generator().MulVartime(*scalar));
    }
    const auto wide{provider.ConsumeBytes<uint8_t>(p384::WIDE_SIZE)};
    if (wide.size() == p384::WIDE_SIZE) (void)p384::Scalar::FromWideBytes(wide);
    (void)p384::HashToCurve(provider.ConsumeRemainingBytes<uint8_t>(), Span<const uint8_t>{});
}

// Nothing the fuzzer makes is a partial evaluation of the fixed message unless it has the one right value
FUZZ_TARGET(tvrf_partial_eval)
{
    const FuzzQuorum& quorum{Quorum()};
    const auto eval{ParseCanonical<tvrf::PartialEval>(buffer)};
    if (!eval) return;
    for (size_t member{0}; member < 3; ++member) {
        if (tvrf::VerifyPartial(quorum.key.PublicShare(member), quorum.ctx, *eval)) {
            assert(member == 0);
            assert(eval->sigma == quorum.eval.sigma);
        }
    }
}

FUZZ_TARGET(tvrf_certificate)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const FuzzQuorum& quorum{provider.ConsumeBool() ? LargeQuorum() : Quorum()};

    // a valid certificate with one byte changed is not one
    auto mutated{Ser(quorum.cert)};
    const size_t position{provider.ConsumeIntegralInRange<size_t>(0, mutated.size() - 1)};
    const uint8_t change{provider.ConsumeIntegral<uint8_t>()};
    mutated[position] ^= change;
    const auto mutated_cert{Parse<tvrf::Certificate>(mutated)};
    assert(change == 0 ? mutated_cert && tvrf::VerifyCertificate(quorum.key, quorum.msg, *mutated_cert)
                       : !mutated_cert || !tvrf::VerifyCertificate(quorum.key, quorum.msg, *mutated_cert));
    // The form a certificate travels in is its bytes. Reading it decodes no point, so it reads
    // whenever the layout is right, and it is a certificate exactly if the decoded form is one.
    const auto lazy_mutated{Parse<tvrf::LazyCertificate>(mutated)};
    assert(!mutated_cert || lazy_mutated);
    if (lazy_mutated) {
        assert(std::ranges::equal(Ser(*lazy_mutated), mutated));
        const auto decoded{lazy_mutated->Decode()};
        assert(decoded.has_value() == mutated_cert.has_value());
        assert(!decoded || *decoded == *mutated_cert);
        assert(llmq::VerifyP384Certificate(quorum.key, quorum.msg, *lazy_mutated) == (change == 0));
    }

    // anything else: it parses or not, and verifies only if it combines to the quorum's output
    const auto bytes{provider.ConsumeRemainingBytes<uint8_t>()};
    const auto cert{ParseCanonical<tvrf::Certificate>(bytes)};
    const auto lazy{ParseCanonical<tvrf::LazyCertificate>(bytes)};
    assert(!cert || lazy);
    if (lazy) {
        assert(lazy->Decode().has_value() == cert.has_value());
        const auto verdict{llmq::CheckP384Certificate(quorum.key, quorum.msg, *lazy)};
        assert((verdict == llmq::P384CertVerdict::VALID) == (cert && tvrf::VerifyCertificate(quorum.key, quorum.msg, *cert)));
    }
    if (!cert) return;
    assert(cert->signers.size() <= tvrf::MAX_MEMBERS);
    assert(cert->CountSigners() == cert->evals.size());
    assert(cert->SignerIndexes().size() == cert->evals.size());
    if (tvrf::VerifyCertificate(quorum.key, quorum.msg, *cert)) {
        assert(*tvrf::Combine(*cert) == *tvrf::Combine(quorum.cert));
    }
    (void)tvrf::Combine(*cert);
}

// What consensus asks of a certificate: a quorum takes it exactly if it is a certificate for the
// verification vector of its commitment and each of its signers is a member the DKG kept.
//
// The quorum is built on one of two dealings and the certificate is made under either. A
// reorganisation can mine another commitment for a quorum hash, and a certificate that verified
// under the vector of one must not be taken under the vector of the other, whatever the memory
// of verified certificates holds by then (it is kept across the inputs of a run).
//
// The expectation is stated with the decoded forms and tvrf::VerifyCertificate. The quorum reads
// the bytes and decodes one evaluation at a time (llmq::CheckP384Certificate).
FUZZ_TARGET(p384_quorum_verify, .init = initialize_p384_chain_params)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const bool large{provider.ConsumeBool()};
    const FuzzQuorum& first{large ? LargeQuorum() : Quorum()};
    const FuzzQuorum& second{large ? OtherLargeQuorum() : OtherQuorum()};
    const FuzzQuorum& of_quorum{provider.ConsumeBool() ? first : second};
    const FuzzQuorum& of_certificate{provider.ConsumeBool() ? first : second};

    Consensus::LLMQParams params{Consensus::available_llmqs.front()};
    params.type = Consensus::LLMQType::LLMQ_P384_CHAINLOCKS;
    params.size = static_cast<int>(of_quorum.size);
    params.threshold = static_cast<int>(of_quorum.threshold);
    // most members valid, so that a signer set is often one of valid members only
    std::vector<bool> valid(of_quorum.size);
    for (size_t member{0}; member < of_quorum.size; ++member) valid[member] = provider.ConsumeIntegralInRange<uint8_t>(0, 15) != 0;
    // a quorum can have fewer members than its type has indexes
    const size_t member_count{provider.ConsumeBool() ? of_quorum.size : provider.ConsumeIntegralInRange<size_t>(0, of_quorum.size)};
    std::vector<CDeterministicMNCPtr> members;
    for (size_t member{0}; member < member_count; ++member) members.push_back(std::make_shared<const CDeterministicMN>(member));
    static CBLSWorker worker;
    static const CBlockIndex base;
    const auto quorum_on = [&](const FuzzQuorum& dealt) {
        auto qc{std::make_unique<llmq::CFinalCommitment>()};
        qc->llmqType = params.type;
        qc->nVersion = llmq::CFinalCommitment::P384_NON_INDEXED_QUORUM_VERSION;
        qc->p384Vvec = tvrf::LazyPoints{dealt.dealing.vvec};
        qc->validMembers = valid;
        return llmq::CQuorum{params, worker, std::move(qc), &base, uint256::ONE, members};
    };
    const llmq::CQuorum quorum{quorum_on(of_quorum)};

    // a certificate of any `threshold` members, as it is or with a byte changed
    std::vector<uint16_t> signers(of_certificate.size);
    std::iota(signers.begin(), signers.end(), uint16_t{0});
    for (size_t i{0}; i < of_certificate.threshold; ++i) {
        std::swap(signers[i], signers[provider.ConsumeIntegralInRange<size_t>(i, of_certificate.size - 1)]);
    }
    signers.resize(of_certificate.threshold);
    auto bytes{Ser(of_certificate.CertificateOf(signers))};
    if (provider.ConsumeBool()) {
        bytes[provider.ConsumeIntegralInRange<size_t>(0, bytes.size() - 1)] ^= provider.ConsumeIntegral<uint8_t>();
    }
    const auto lazy{Parse<tvrf::LazyCertificate>(bytes)};
    const auto cert{Parse<tvrf::Certificate>(bytes)};
    assert(!cert || lazy);
    if (!lazy) return;
    const uint256 sign_hash{provider.ConsumeBool() ? of_certificate.msg : uint256{2}};

    const auto expected_under = [&](const FuzzQuorum& dealt) {
        bool expected{cert && tvrf::VerifyCertificate(dealt.key, sign_hash, *cert)};
        for (const uint16_t signer : lazy->SignerIndexes()) {
            expected = expected && signer < members.size() && signer < valid.size() && valid[signer];
        }
        return expected;
    };
    const bool expected{expected_under(of_quorum)};
    assert(quorum.VerifyP384(sign_hash, *lazy) == expected);
    // what verified for one dealing is asked of the other right after, and again of the first
    const FuzzQuorum& other_dealing{&of_quorum == &first ? second : first};
    assert(quorum_on(other_dealing).VerifyP384(sign_hash, *lazy) == expected_under(other_dealing));
    assert(quorum.VerifyP384(sign_hash, *lazy) == expected);
    // a certificate is one for at most one of the two dealings
    assert(!(expected && expected_under(other_dealing)));
    if (&of_quorum == &of_certificate &&
        std::ranges::all_of(signers, [&](uint16_t signer) { return signer < members.size() && valid[signer]; }) &&
        std::ranges::equal(bytes, Ser(of_certificate.CertificateOf(signers))) && sign_hash == of_certificate.msg) {
        // an honest certificate of valid members is always taken
        assert(expected);
    }
}

FUZZ_TARGET(p384_ecdsa)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const uint256 hash{ConsumeUInt256(provider)};
    const auto key{p384::Scalar::FromBytes(provider.ConsumeBytes<uint8_t>(p384::SCALAR_SIZE))};
    if (key && !key->IsZero()) {
        const p384::Point pubkey{p384::Point::MulGen(*key)};
        const tvrf::EcdsaSig sig{tvrf::SignEcdsa(*key, hash)};
        assert(tvrf::VerifyEcdsa(pubkey, hash, sig));
        // the other value of s is the same signature to plain ECDSA and is refused here
        const auto s{p384::Scalar::FromBytes(Span{sig.bytes}.subspan(p384::SCALAR_SIZE))};
        assert(s);
        tvrf::EcdsaSig high_s{sig};
        std::ranges::copy(s->Negate().ToBytes(), high_s.bytes.begin() + p384::SCALAR_SIZE);
        assert(!tvrf::VerifyEcdsa(pubkey, hash, high_s));
    }
    const auto pubkey{p384::Point::FromCompressed(provider.ConsumeBytes<uint8_t>(p384::POINT_SIZE))};
    const auto sig{Parse<tvrf::EcdsaSig>(provider.ConsumeBytes<uint8_t>(tvrf::ECDSA_SIG_SIZE))};
    if (pubkey && sig) (void)tvrf::VerifyEcdsa(*pubkey, hash, *sig);
    (void)ParseCanonical<tvrf::OperatorPubKey>(provider.ConsumeRemainingBytes<uint8_t>());
}

FUZZ_TARGET(tvrf_share_encryption)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const uint256 context{ConsumeUInt256(provider)};
    const size_t index{provider.ConsumeIntegralInRange<size_t>(0, 2)};
    const auto key{p384::Scalar::FromBytes(provider.ConsumeBytes<uint8_t>(p384::SCALAR_SIZE))};
    const auto share{p384::Scalar::FromBytes(provider.ConsumeBytes<uint8_t>(p384::SCALAR_SIZE))};
    if (!key || key->IsZero() || !share) return;
    const p384::Point pubkey{p384::Point::MulGen(*key)};

    std::vector<std::optional<p384::Point>> recipients(3);
    recipients[index] = pubkey;
    const std::vector<p384::Scalar> shares(3, *share);
    const tvrf::EncryptedShares encrypted{tvrf::EncryptShares(recipients, shares, context)};
    const auto decrypted{tvrf::DecryptShare(encrypted, index, *key, pubkey, context)};
    assert(decrypted && *decrypted == *share);
    assert(!tvrf::DecryptShare(encrypted, (index + 1) % 3, *key, pubkey, context));
    assert(!tvrf::DecryptShare(encrypted, index, *key, pubkey, uint256::ONE == context ? uint256::ZERO : uint256::ONE));

    // a ciphertext from the wire
    const auto wire{ParseCanonical<tvrf::EncryptedShares>(provider.ConsumeRemainingBytes<uint8_t>())};
    if (wire) {
        for (size_t i{0}; i < wire->blobs.size(); ++i) (void)tvrf::DecryptShare(*wire, i, *key, pubkey, context);
    }
}

// As dkg_message_framing for the P-384 form of the messages: what the worker accepts, intake accepts
FUZZ_TARGET(p384_dkg_messages, .init = initialize_p384_chain_params)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const Consensus::LLMQParams params{P384Params(provider)};
    const uint8_t which{provider.ConsumeIntegralInRange<uint8_t>(0, 3)};
    auto payload{provider.ConsumeRemainingBytes<uint8_t>()};
    // the type is the first byte of every DKG message
    if (!payload.empty() && provider.ConsumeBool()) payload[0] = static_cast<uint8_t>(params.type);
    const DataStream stream{payload};

    const auto check = [&]<typename Message>(std::string_view msg_type) {
        const auto msg{Parse<Message>(payload)};
        const bool typed_ok{msg && msg->IsP384() && llmq::CheckDKGMessageStructure(*msg, params)};
        const bool framing_ok{llmq::CheckDKGMessageWireStructure(msg_type, stream, params)};
        if (msg && msg->IsP384()) {
            assert(Ser(*msg) == payload);
            assert(!typed_ok || framing_ok);
        }
    };
    switch (which) {
    case 0:
        check.operator()<llmq::CDKGContribution>(NetMsgType::QCONTRIB);
        break;
    case 1:
        check.operator()<llmq::CDKGComplaint>(NetMsgType::QCOMPLAINT);
        break;
    case 2:
        check.operator()<llmq::CDKGJustification>(NetMsgType::QJUSTIFICATION);
        break;
    default:
        check.operator()<llmq::CDKGPrematureCommitment>(NetMsgType::QPCOMMITMENT);
        break;
    }
}

FUZZ_TARGET(p384_commitment, .init = initialize_p384_chain_params)
{
    const auto qc{Parse<llmq::CFinalCommitment>(buffer)};
    if (!qc) return;
    if (qc->IsP384()) {
        assert(std::ranges::equal(Ser(*qc), buffer));
        assert(qc->p384Vvec.size() <= Consensus::MAX_LLMQ_SIZE);
        assert(qc->p384MembersSigs.size() <= Consensus::MAX_LLMQ_SIZE);
        assert(qc->p384Vvec.empty() || qc->quorumVvecHash == qc->p384Vvec.Hash());
        // the vector is read as bytes: its hash is that of the decoded vector where it decodes
        if (const auto points{qc->p384Vvec.Decode()}; points && !points->empty()) {
            assert(qc->quorumVvecHash == tvrf::HashVerificationVector(*points));
        }
        (void)qc->P384FormsDecode();
    }
    (void)qc->IsNull();
    (void)qc->VerifyNull();
    (void)qc->CountSigners();
    (void)qc->QuorumPublicKeyString();
    for (const auto& params : Consensus::available_llmqs) (void)qc->VerifySizes(params);
}

// Everything that carries a share or a certificate over the network, in a block or in a database
FUZZ_TARGET(p384_signed_objects, .init = initialize_p384_chain_params)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const uint8_t which{provider.ConsumeIntegralInRange<uint8_t>(0, 10)};
    const auto bytes{provider.ConsumeRemainingBytes<uint8_t>()};
    switch (which) {
    case 9:
        // A service update in either form: authorised by the BLS or by the P-384 operator key
        if (const auto payload{Parse<CProUpServTx>(bytes)}) {
            (void)::SerializeSigHash(*payload);
            (void)Ser(*payload);
        }
        break;
    case 10:
        if (const auto payload{Parse<CProUpRevTx>(bytes)}) {
            (void)::SerializeSigHash(*payload);
            if (payload->fP384Auth) assert(Ser(*payload) == bytes);
        }
        break;
    case 0:
        if (const auto share{Parse<llmq::CSigShare>(bytes)}; share && share->p384Share) {
            assert(Ser(*share) == bytes);
            (void)share->GetSignHash();
        }
        break;
    case 1:
        if (const auto sig{Parse<llmq::CRecoveredSig>(bytes)}) {
            (void)sig->GetHash();
            if (sig->IsP384()) {
                assert(sig->p384Cert != nullptr);
                assert(Ser(*sig) == bytes);
            }
        }
        break;
    case 2:
        try {
            DataStream stream{bytes};
            const auto batches{llmq::UnserializeBatchedSigShares(stream, /*p384=*/true)};
            size_t total{0};
            for (const auto& batch : batches) {
                assert(batch.sigShares.empty());
                total += batch.p384Shares.size();
                (void)batch.ToInvString();
            }
            assert(total <= llmq::MAX_MSGS_TOTAL_BATCHED_SIGS);
        } catch (const std::ios_base::failure&) {
        }
        break;
    case 3:
        try {
            DataStream stream{bytes};
            chainlock::ChainLockSig clsig;
            stream >> Using<chainlock::P384ChainLockFormatter>(clsig);
            if (stream.empty()) {
                assert(clsig.IsP384());
                assert(Ser(clsig) == bytes);
                (void)clsig.GetHash();
                (void)clsig.ToString();
            }
        } catch (const std::ios_base::failure&) {
        }
        break;
    case 4:
        if (const auto lock{Parse<instantsend::InstantSendLock>(bytes)}) {
            (void)lock->GetRequestId();
            (void)lock->TriviallyValid();
            if (lock->IsP384()) assert(Ser(*lock) == bytes);
        }
        break;
    case 5:
        if (const auto payload{Parse<MNHFTxPayload>(bytes)}) {
            TxValidationState state;
            (void)payload->IsTriviallyValid(state);
            (void)payload->GetRequestId();
            if (payload->IsP384()) assert(Ser(*payload) == bytes);
        }
        break;
    case 6:
        if (const auto payload{Parse<CAssetUnlockPayload>(bytes)}) {
            if (payload->HasProof()) assert(Ser(*payload) == bytes);
            CMutableTransaction tx;
            tx.nVersion = 3;
            tx.nType = TRANSACTION_ASSET_UNLOCK;
            tx.vExtraPayload = bytes;
            (void)tx.GetHash();
            (void)CTransaction{tx}.GetInstanceHash();
        }
        break;
    case 7:
        if (const auto cbtx{Parse<CCbTx>(bytes)}; cbtx && cbtx->nVersion >= CCbTx::Version::P384_CHAINLOCK) {
            (void)cbtx->HasP384ChainLock();
            (void)cbtx->ToString();
        }
        break;
    default:
        if (const auto payload{Parse<CProUpP384Tx>(bytes)}) {
            TxValidationState state;
            (void)payload->IsTriviallyValid(state);
        }
        break;
    }
}

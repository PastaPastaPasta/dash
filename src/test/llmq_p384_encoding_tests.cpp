// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/util/setup_common.h>

#include <bls/bls.h>
#include <chainlock/chainlock.h>
#include <evo/assetlocktx.h>
#include <evo/cbtx.h>
#include <evo/mnhftx.h>
#include <evo/specialtx.h>
#include <hash.h>
#include <instantsend/lock.h>
#include <llmq/blockprocessor.h>
#include <llmq/commitment.h>
#include <llmq/dkgmessages.h>
#include <llmq/net_signing.h>
#include <llmq/p384_cert.h>
#include <llmq/signing.h>
#include <llmq/signing_shares.h>
#include <primitives/transaction.h>
#include <random.h>
#include <streams.h>
#include <test/data/p384_certificate_verdicts.json.h>
#include <test/util/json.h>
#include <tvrf/opkey.h>
#include <tvrf/tvrf.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <atomic>
#include <vector>

using Consensus::LLMQType;

namespace {
template <typename T>
std::vector<uint8_t> Ser(const T& obj)
{
    DataStream ss{};
    ss << obj;
    return {UCharCast(ss.data()), UCharCast(ss.data()) + ss.size()};
}

template <typename T>
T Deser(const std::vector<uint8_t>& bytes)
{
    DataStream ss{bytes};
    T obj;
    ss >> obj;
    BOOST_CHECK(ss.empty());
    return obj;
}

//! Whether the bytes read as a T with nothing left over
template <typename T>
bool Parses(const std::vector<uint8_t>& bytes)
{
    try {
        DataStream ss{bytes};
        T obj;
        ss >> obj;
        return ss.empty();
    } catch (const std::exception&) {
        return false;
    }
}

//! A quorum of 3 with threshold 2, its message and the certificates of two different signer sets
struct TestQuorum {
    tvrf::Dealing dealing{tvrf::Deal(2, 3)};
    tvrf::QuorumKey key{dealing.vvec, 3};
    uint256 msg{GetRandHash()};

    tvrf::PartialEval Eval(size_t member) const
    {
        return tvrf::Evaluate(dealing.shares[member], key.PublicShare(member), tvrf::MessageContext{msg});
    }
    tvrf::LazyCertificate Cert(uint16_t a, uint16_t b) const
    {
        return tvrf::LazyCertificate{*tvrf::BuildCertificate(3, 2, {{a, Eval(a)}, {b, Eval(b)}})};
    }
};

CBLSSignature RandomBLSSig()
{
    CBLSSecretKey key;
    key.MakeNewKey();
    return key.Sign(GetRandHash());
}
} // namespace

//! A chain on which the P-384 deployment can activate: elsewhere its quorum types and wire forms do not exist
struct P384TestingSetup : public BasicTestingSetup {
    P384TestingSetup() : BasicTestingSetup{ChainType::REGTEST, {"-vbparams=p384tvrf:0:999999999999"}} {}
};

BOOST_FIXTURE_TEST_SUITE(llmq_p384_encoding_tests, P384TestingSetup)

// A P-384 commitment carries the verification vector, the certificate and one signature per signer;
// its vector hash is derived when read. A BLS commitment's encoding is what it was.
BOOST_AUTO_TEST_CASE(commitment)
{
    const TestQuorum quorum;
    llmq::CFinalCommitment qc;
    qc.nVersion = llmq::CFinalCommitment::P384_NON_INDEXED_QUORUM_VERSION;
    qc.llmqType = LLMQType::LLMQ_P384_CHAINLOCKS;
    qc.quorumHash = GetRandHash();
    qc.signers = {true, true, false};
    qc.validMembers = {true, true, true};
    qc.p384Vvec = tvrf::LazyPoints{quorum.dealing.vvec};
    qc.quorumVvecHash = tvrf::HashVerificationVector(quorum.dealing.vvec);
    BOOST_CHECK(qc.quorumVvecHash == qc.p384Vvec.Hash());
    qc.p384QuorumCert = quorum.Cert(0, 1);
    qc.p384MembersSigs = {tvrf::SignEcdsa(tvrf::RandomScalar(), quorum.msg), tvrf::SignEcdsa(tvrf::RandomScalar(), quorum.msg)};
    BOOST_CHECK(qc.IsP384());
    BOOST_CHECK(!qc.IsNull());

    const auto bytes{Ser(qc)};
    // version, type, quorum hash, two bit sets, vector, certificate, signatures
    BOOST_CHECK_EQUAL(bytes.size(), 2 + 1 + 32 + 2 + 2 + (1 + 2 * 49) + (1 + 1 + 2 * 113) + (1 + 2 * 96));
    const auto read{Deser<llmq::CFinalCommitment>(bytes)};
    BOOST_CHECK(read.p384Vvec == qc.p384Vvec);
    BOOST_CHECK(read.p384QuorumCert == qc.p384QuorumCert);
    BOOST_CHECK(read.p384MembersSigs == qc.p384MembersSigs);
    BOOST_CHECK(read.quorumVvecHash == qc.quorumVvecHash);
    BOOST_CHECK_EQUAL(read.QuorumPublicKeyString(), quorum.dealing.vvec[0].ToString());
    BOOST_CHECK(Ser(read) == bytes);

    // the indexed version adds the quorum index
    qc.nVersion = llmq::CFinalCommitment::P384_INDEXED_QUORUM_VERSION;
    qc.llmqType = LLMQType::LLMQ_P384_INSTANTSEND;
    qc.quorumIndex = 1;
    BOOST_CHECK_EQUAL(Ser(qc).size(), bytes.size() + 2);
    BOOST_CHECK_EQUAL(Deser<llmq::CFinalCommitment>(Ser(qc)).quorumIndex, 1);

    // cut short, followed by something, or with a point that is not on the curve
    for (size_t cut : {size_t{1}, size_t{40}, bytes.size() / 2, bytes.size() - 1}) {
        BOOST_CHECK(!Parses<llmq::CFinalCommitment>({bytes.begin(), bytes.begin() + cut}));
    }
    auto trailing{bytes};
    trailing.push_back(0);
    BOOST_CHECK(!Parses<llmq::CFinalCommitment>(trailing));
    // (a point is decoded when the commitment is verified, not when it is read)
    BOOST_CHECK(read.P384FormsDecode());
    auto bad_point{bytes};
    bad_point[2 + 1 + 32 + 2 + 2 + 1] = 0x05;
    BOOST_CHECK(!Deser<llmq::CFinalCommitment>(bad_point).P384FormsDecode());
    auto bad_eval{bytes};
    bad_eval[2 + 1 + 32 + 2 + 2 + (1 + 2 * 49) + 1 + 1] = 0x05;
    BOOST_CHECK(!Deser<llmq::CFinalCommitment>(bad_eval).P384FormsDecode());

    // a null P-384 commitment has no vector, certificate or signatures
    llmq::CFinalCommitment null_qc;
    null_qc.nVersion = llmq::CFinalCommitment::P384_NON_INDEXED_QUORUM_VERSION;
    null_qc.llmqType = LLMQType::LLMQ_P384_CHAINLOCKS;
    null_qc.quorumHash = GetRandHash();
    null_qc.signers.assign(3, false);
    null_qc.validMembers.assign(3, false);
    BOOST_CHECK(null_qc.IsNull());
    BOOST_CHECK(Deser<llmq::CFinalCommitment>(Ser(null_qc)).IsNull());

    // a BLS commitment: the same bytes in and out, none of the P-384 fields in them
    llmq::CFinalCommitment bls_qc;
    bls_qc.nVersion = llmq::CFinalCommitment::BASIC_BLS_NON_INDEXED_QUORUM_VERSION;
    bls_qc.llmqType = LLMQType::LLMQ_TEST;
    bls_qc.quorumHash = GetRandHash();
    bls_qc.signers = {true, true, false};
    bls_qc.validMembers = {true, true, true};
    bls_qc.quorumVvecHash = GetRandHash();
    bls_qc.quorumSig = RandomBLSSig();
    bls_qc.membersSig = RandomBLSSig();
    BOOST_CHECK(!bls_qc.IsP384());
    BOOST_CHECK_EQUAL(Ser(bls_qc).size(), 2 + 1 + 32 + 2 + 2 + 48 + 32 + 96 + 96);
    BOOST_CHECK(Ser(Deser<llmq::CFinalCommitment>(Ser(bls_qc))) == Ser(bls_qc));
}

BOOST_AUTO_TEST_CASE(dkg_messages)
{
    const TestQuorum quorum;
    const p384::Scalar operator_key{tvrf::RandomScalar()};
    const uint256 context{GetRandHash()};

    llmq::CDKGContribution contribution;
    contribution.llmqType = LLMQType::LLMQ_P384_CHAINLOCKS;
    contribution.quorumHash = GetRandHash();
    contribution.proTxHash = GetRandHash();
    contribution.p384Vvec = std::make_shared<const std::vector<p384::Point>>(quorum.dealing.vvec);
    contribution.p384Pop = tvrf::SignEcdsa(quorum.dealing.secret, context);
    const std::vector<std::optional<p384::Point>> recipients(3, p384::Point::MulGen(operator_key));
    contribution.p384Shares = std::make_shared<const tvrf::EncryptedShares>(tvrf::EncryptShares(recipients, quorum.dealing.shares, context));
    contribution.p384Sig = tvrf::SignEcdsa(operator_key, context);
    const auto contribution_bytes{Ser(contribution)};
    BOOST_CHECK_EQUAL(contribution_bytes.size(), 1 + 32 + 32 + (1 + 2 * 49) + 96 + (49 + 1 + 3 * 64) + 96);
    const auto contribution_read{Deser<llmq::CDKGContribution>(contribution_bytes)};
    BOOST_CHECK(*contribution_read.p384Vvec == *contribution.p384Vvec);
    BOOST_CHECK(contribution_read.p384Pop == contribution.p384Pop);
    BOOST_CHECK(contribution_read.p384Sig == contribution.p384Sig);
    BOOST_CHECK(Ser(contribution_read) == contribution_bytes);
    // the member can read its share back, and only its own
    const auto share{tvrf::DecryptShare(*contribution_read.p384Shares, 1, operator_key, p384::Point::MulGen(operator_key), context)};
    BOOST_REQUIRE(share);
    BOOST_CHECK(*share == quorum.dealing.shares[1]);
    BOOST_CHECK(!tvrf::DecryptShare(*contribution_read.p384Shares, 1, operator_key, p384::Point::MulGen(operator_key), GetRandHash()));
    BOOST_CHECK(!Parses<llmq::CDKGContribution>({contribution_bytes.begin(), contribution_bytes.end() - 1}));

    // a vector or a share list longer than any quorum is refused before it is read
    DataStream oversized{};
    oversized << uint8_t{120} << uint256{} << uint256{};
    WriteCompactSize(oversized, 401);
    BOOST_CHECK(!Parses<llmq::CDKGContribution>({UCharCast(oversized.data()), UCharCast(oversized.data()) + oversized.size()}));

    llmq::CDKGComplaint complaint;
    complaint.llmqType = LLMQType::LLMQ_P384_CHAINLOCKS;
    complaint.quorumHash = GetRandHash();
    complaint.proTxHash = GetRandHash();
    complaint.badMembers = {false, true, false};
    complaint.complainForMembers = {true, false, false};
    complaint.p384Sig = tvrf::SignEcdsa(operator_key, complaint.GetSignHash());
    const auto complaint_read{Deser<llmq::CDKGComplaint>(Ser(complaint))};
    BOOST_CHECK(complaint_read.p384Sig == complaint.p384Sig);
    BOOST_CHECK(complaint_read.GetSignHash() == complaint.GetSignHash());
    BOOST_CHECK(tvrf::VerifyEcdsa(p384::Point::MulGen(operator_key), complaint_read.GetSignHash(), complaint_read.p384Sig));

    llmq::CDKGJustification justification;
    justification.llmqType = LLMQType::LLMQ_P384_CHAINLOCKS;
    justification.quorumHash = GetRandHash();
    justification.proTxHash = GetRandHash();
    justification.p384Contributions = {{0, quorum.dealing.shares[0]}, {2, quorum.dealing.shares[2]}};
    justification.p384Sig = tvrf::SignEcdsa(operator_key, justification.GetSignHash());
    const auto justification_bytes{Ser(justification)};
    BOOST_CHECK_EQUAL(justification_bytes.size(), 1 + 32 + 32 + 1 + 2 * (4 + 48) + 96);
    const auto justification_read{Deser<llmq::CDKGJustification>(justification_bytes)};
    BOOST_CHECK(justification_read.p384Contributions[1].share == quorum.dealing.shares[2]);
    BOOST_CHECK(justification_read.GetSignHash() == justification.GetSignHash());
    // a share that is not below the group order
    auto bad_share{justification_bytes};
    std::fill_n(bad_share.begin() + 1 + 32 + 32 + 1 + 4, 48, 0xff);
    BOOST_CHECK(!Parses<llmq::CDKGJustification>(bad_share));

    llmq::CDKGPrematureCommitment commitment;
    commitment.llmqType = LLMQType::LLMQ_P384_CHAINLOCKS;
    commitment.quorumHash = GetRandHash();
    commitment.proTxHash = GetRandHash();
    commitment.validMembers = {true, true, true};
    commitment.p384QuorumPublicKey = quorum.key.PublicKey();
    commitment.quorumVvecHash = tvrf::HashVerificationVector(quorum.dealing.vvec);
    commitment.p384QuorumSig = quorum.Eval(0);
    commitment.p384Sig = tvrf::SignEcdsa(operator_key, commitment.GetSignHash());
    const auto commitment_bytes{Ser(commitment)};
    BOOST_CHECK_EQUAL(commitment_bytes.size(), 1 + 32 + 32 + 2 + 49 + 32 + 113 + 96);
    const auto commitment_read{Deser<llmq::CDKGPrematureCommitment>(commitment_bytes)};
    BOOST_CHECK(commitment_read.p384QuorumPublicKey == commitment.p384QuorumPublicKey);
    BOOST_CHECK(commitment_read.GetSignHash() == commitment.GetSignHash());
    // the commitment hash covers the valid members
    commitment.validMembers[2] = false;
    BOOST_CHECK(commitment.GetSignHash() != commitment_read.GetSignHash());
}

BOOST_AUTO_TEST_CASE(sig_shares)
{
    const TestQuorum quorum;
    const uint256 quorum_hash{GetRandHash()}, id{GetRandHash()}, msg_hash{GetRandHash()};

    // a share says which commitment of its quorum it is for: the hash of the verification vector
    const uint256 commitment{tvrf::LazyPoints{quorum.dealing.vvec}.Hash()};
    const llmq::CSigShare share{LLMQType::LLMQ_P384_CHAINLOCKS, quorum_hash, id, msg_hash, 2, tvrf::LazyPartialEval{quorum.Eval(2)}, commitment};
    // (in the message of its own: the share of a BLS quorum in QSIGSHARE is what it was)
    DataStream share_stream{};
    share_stream << Using<llmq::P384SigShareFormatter>(share);
    const std::vector<uint8_t> bytes{UCharCast(share_stream.data()), UCharCast(share_stream.data()) + share_stream.size()};
    BOOST_CHECK_EQUAL(bytes.size(), 1 + 32 + 2 + 32 + 32 + 113 + 32);
    llmq::CSigShare read;
    share_stream >> Using<llmq::P384SigShareFormatter>(read);
    BOOST_CHECK(share_stream.empty());
    BOOST_REQUIRE(read.p384Share != nullptr);
    const llmq::CSigShare bls_share{LLMQType::LLMQ_TEST, quorum_hash, id, msg_hash, 2, CBLSLazySignature{}};
    BOOST_CHECK_EQUAL(Ser(bls_share).size(), 1 + 32 + 2 + 32 + 32 + 96);
    BOOST_CHECK_EQUAL(Ser(llmq::CSigShare{LLMQType::LLMQ_P384_CHAINLOCKS, quorum_hash, id, msg_hash, 2, CBLSLazySignature{}}).size(), 1 + 32 + 2 + 32 + 32 + 96);
    BOOST_CHECK(Ser(*read.p384Share) == Ser(*share.p384Share));
    BOOST_CHECK(read.p384Commitment == commitment);
    // so does the announcement of a session, and that of a BLS quorum is what it was
    const llmq::CSigSesAnn ann{7, LLMQType::LLMQ_P384_CHAINLOCKS, quorum_hash, id, msg_hash, commitment};
    DataStream ann_stream{};
    ann_stream << Using<llmq::P384SigSesAnnFormatter>(ann);
    BOOST_CHECK_EQUAL(ann_stream.size(), 1U + 1 + 32 + 32 + 32 + 32);
    llmq::CSigSesAnn ann_read;
    ann_stream >> Using<llmq::P384SigSesAnnFormatter>(ann_read);
    BOOST_CHECK(ann_stream.empty() && ann_read.getP384Commitment() == commitment && ann_read.getSessionId() == 7);
    BOOST_CHECK_EQUAL(Ser(llmq::CSigSesAnn{7, LLMQType::LLMQ_TEST, quorum_hash, id, msg_hash}).size(), 1 + 1 + 32 + 32 + 32);
    // QSIGSESANN has one form, whatever quorum type it names
    BOOST_CHECK_EQUAL(Ser(ann).size(), 1 + 1 + 32 + 32 + 32);
    BOOST_CHECK_EQUAL(read.getQuorumMember(), 2);
    BOOST_CHECK(read.GetSignHash() == llmq::SignHash(LLMQType::LLMQ_P384_CHAINLOCKS, quorum_hash, id, msg_hash).Get());
    BOOST_CHECK(!Parses<llmq::CSigShare>({bytes.begin(), bytes.end() - 1}));
    // the bytes are not a share in QSIGSHARE: 145 bytes where a 96-byte signature goes
    BOOST_CHECK(!Parses<llmq::CSigShare>(bytes));

    // a batch of P-384 shares in its own wire form
    llmq::CBatchedSigShares batch;
    batch.sessionId = 77;
    batch.p384Shares = {{0, tvrf::LazyPartialEval{quorum.Eval(0)}}, {2, tvrf::LazyPartialEval{quorum.Eval(2)}}};
    BOOST_CHECK_EQUAL(batch.Count(), 2U);
    DataStream wire{};
    wire << std::vector<llmq::CBatchedSigShares>{} ;
    wire.clear();
    WriteCompactSize(wire, 1);
    wire << Using<llmq::P384BatchedSigSharesFormatter>(batch);
    BOOST_CHECK_EQUAL(wire.size(), 1 + 1 + 1 + 2 * (2 + 113));
    const auto batches{llmq::UnserializeBatchedSigShares(wire, /*p384=*/true)};
    BOOST_REQUIRE_EQUAL(batches.size(), 1U);
    BOOST_CHECK_EQUAL(batches[0].sessionId, 77U);
    BOOST_CHECK(batches[0].sigShares.empty());
    BOOST_REQUIRE_EQUAL(batches[0].p384Shares.size(), 2U);
    BOOST_CHECK_EQUAL(batches[0].p384Shares[1].first, 2);

    // more shares in one message than the largest quorum has members
    DataStream too_many{};
    WriteCompactSize(too_many, 1);
    too_many << VARINT(uint32_t{1});
    WriteCompactSize(too_many, llmq::MAX_MSGS_TOTAL_BATCHED_SIGS + 1);
    BOOST_CHECK_THROW(llmq::UnserializeBatchedSigShares(too_many, /*p384=*/true), std::ios_base::failure);
}

// Two certificates of one request are one recovered signature: the same hash. A BLS one hashes its bytes.
BOOST_AUTO_TEST_CASE(recovered_sig)
{
    const TestQuorum quorum;
    const uint256 quorum_hash{GetRandHash()}, id{GetRandHash()}, msg_hash{GetRandHash()};

    const uint256 commitment{GetRandHash()};
    const llmq::CRecoveredSig a{LLMQType::LLMQ_P384_CHAINLOCKS, quorum_hash, id, msg_hash, quorum.Cert(0, 1), commitment};
    const llmq::CRecoveredSig b{LLMQType::LLMQ_P384_CHAINLOCKS, quorum_hash, id, msg_hash, quorum.Cert(1, 2), commitment};
    BOOST_CHECK(Ser(a) != Ser(b));
    BOOST_CHECK(a.GetHash() == b.GetHash());
    BOOST_CHECK(a.GetHash() != llmq::CRecoveredSig(LLMQType::LLMQ_P384_CHAINLOCKS, quorum_hash, id, GetRandHash(), quorum.Cert(0, 1), commitment).GetHash());
    BOOST_CHECK_EQUAL(Ser(a).size(), 1 + 32 + 32 + 32 + 1 + 1 + 2 * 113);
    const auto read{Deser<llmq::CRecoveredSig>(Ser(a))};
    BOOST_REQUIRE(read.p384Cert != nullptr);
    BOOST_CHECK(*read.p384Cert == *a.p384Cert);
    BOOST_CHECK(read.GetHash() == a.GetHash());
    BOOST_CHECK(read.buildSignHash().Get() == a.buildSignHash().Get());

    const llmq::CRecoveredSig bls{LLMQType::LLMQ_TEST, quorum_hash, id, msg_hash, RandomBLSSig()};
    BOOST_CHECK(!bls.IsP384());
    BOOST_CHECK_EQUAL(Ser(bls).size(), 1 + 32 + 32 + 32 + 96);
    BOOST_CHECK(bls.GetHash() == Hash(Ser(bls)));
    BOOST_CHECK(Deser<llmq::CRecoveredSig>(Ser(bls)).GetHash() == bls.GetHash());
}

// A recovered signature of a P-384 quorum is kept under the commitment of the quorum that it was
// made under. When the chain has another commitment for the quorum hash, the ones held go, and
// one that was verified before that and is written after it is not kept either.
BOOST_AUTO_TEST_CASE(recovered_sigs_of_a_replaced_commitment)
{
    const TestQuorum quorum;
    const auto type{LLMQType::LLMQ_P384_CHAINLOCKS};
    const uint256 quorum_hash{GetRandHash()}, first{GetRandHash()}, second{GetRandHash()};
    const auto sig_under{[&](const uint256& commitment) {
        return llmq::CRecoveredSig{type, quorum_hash, GetRandHash(), GetRandHash(), quorum.Cert(0, 1), commitment};
    }};
    const auto held{[](const llmq::CRecoveredSigsDb& db, const llmq::CRecoveredSig& sig) {
        return db.HasRecoveredSigForHash(sig.GetHash()) && db.HasRecoveredSigForSession(sig.buildSignHash().Get()) &&
               db.HasRecoveredSig(sig.getLlmqType(), sig.getId(), sig.getMsgHash());
    }};
    llmq::CRecoveredSigsDb db({.path = m_args.GetDataDirBase() / "p384_sigs", .wipe = true});

    BOOST_CHECK_EQUAL(db.SetP384Commitment(type, quorum_hash, first), 0U);
    const auto a{sig_under(first)}, b{sig_under(first)};
    BOOST_REQUIRE(db.WriteRecoveredSig(a));
    BOOST_REQUIRE(db.WriteRecoveredSig(b));
    // of another quorum hash: not touched by any of this
    const llmq::CRecoveredSig other{type, GetRandHash(), GetRandHash(), GetRandHash(), quorum.Cert(0, 1), first};
    BOOST_REQUIRE(db.WriteRecoveredSig(other));
    BOOST_CHECK_EQUAL(db.SetP384Commitment(type, quorum_hash, first), 0U);
    BOOST_CHECK(held(db, a) && held(db, b));

    BOOST_CHECK_EQUAL(db.SetP384Commitment(type, quorum_hash, second), 2U);
    BOOST_CHECK(!held(db, a) && !held(db, b) && held(db, other));
    // verified under the first commitment while the block with the second was connected
    const auto late{sig_under(first)};
    BOOST_CHECK(!db.WriteRecoveredSig(late));
    BOOST_CHECK(!db.HasRecoveredSigForHash(late.GetHash()) && !db.HasRecoveredSigForSession(late.buildSignHash().Get()));
    const auto c{sig_under(second)};
    BOOST_REQUIRE(db.WriteRecoveredSig(c));
    BOOST_CHECK_EQUAL(db.SetP384Commitment(type, quorum_hash, second), 0U);
    BOOST_CHECK(held(db, c));
    // back on the first chain
    BOOST_CHECK_EQUAL(db.SetP384Commitment(type, quorum_hash, first), 1U);
    BOOST_CHECK(!held(db, c) && held(db, other));
    BOOST_CHECK(db.WriteRecoveredSig(a));
    BOOST_CHECK(held(db, a));
}

BOOST_AUTO_TEST_CASE(chainlock_sig)
{
    const TestQuorum quorum;
    const uint256 block_hash{GetRandHash()};

    const chainlock::ChainLockSig a{1000, block_hash, quorum.Cert(0, 1)};
    const chainlock::ChainLockSig b{1000, block_hash, quorum.Cert(0, 2)};
    BOOST_CHECK(a.IsP384());
    BOOST_CHECK(a.GetHash() == b.GetHash());
    BOOST_CHECK(a.GetHash() != chainlock::ChainLockSig(1001, block_hash, quorum.Cert(0, 1)).GetHash());
    BOOST_CHECK_EQUAL(Ser(a).size(), 4 + 32 + 1 + 1 + 2 * 113);
    DataStream wire{Ser(a)};
    chainlock::ChainLockSig read;
    wire >> Using<chainlock::P384ChainLockFormatter>(read);
    BOOST_CHECK(wire.empty());
    BOOST_CHECK(read.IsP384());
    BOOST_CHECK(read.getP384Cert() == a.getP384Cert());
    BOOST_CHECK_EQUAL(read.getHeight(), 1000);
    BOOST_CHECK(read.GetHash() == a.GetHash());

    // a BLS ChainLock is what it was: 132 bytes, announced by the hash of them
    const chainlock::ChainLockSig bls{1000, block_hash, RandomBLSSig()};
    BOOST_CHECK(!bls.IsP384());
    BOOST_CHECK_EQUAL(Ser(bls).size(), 4 + 32 + 96);
    BOOST_CHECK(bls.GetHash() == Hash(Ser(bls)));
    BOOST_CHECK(bls.GetHash() != a.GetHash());
    BOOST_CHECK(!Deser<chainlock::ChainLockSig>(Ser(bls)).IsP384());
}

// Version 5 of the coinbase payload only appends: every earlier field is where version 4 has it.
BOOST_AUTO_TEST_CASE(coinbase_payload)
{
    const TestQuorum quorum;
    CCbTx cbtx;
    cbtx.nVersion = CCbTx::Version::MERKLE_ROOT_ASSETUNLOCKS;
    cbtx.nHeight = 123456;
    cbtx.merkleRootMNList = GetRandHash();
    cbtx.merkleRootQuorums = GetRandHash();
    cbtx.bestCLHeightDiff = 3;
    cbtx.bestCLSignature.Set(RandomBLSSig());
    cbtx.creditPoolBalance = 987654321;
    cbtx.merkleRootAssetUnlocks = GetRandHash();
    const auto v4{Ser(cbtx)};
    BOOST_CHECK(!cbtx.HasP384ChainLock());

    cbtx.nVersion = CCbTx::Version::P384_CHAINLOCK;
    const auto v5_none{Ser(cbtx)};
    BOOST_CHECK_EQUAL(v5_none.size(), v4.size() + 1 + 49 + 1);
    BOOST_CHECK(std::equal(v4.begin() + 2, v4.end(), v5_none.begin() + 2));
    BOOST_CHECK(!Deser<CCbTx>(v5_none).HasP384ChainLock());

    const tvrf::LazyCertificate cert{quorum.Cert(0, 1)};
    cbtx.p384BestCLHeightDiff = 300;
    cbtx.p384BestCLOutput = tvrf::Combine(*cert.Decode())->ToCompressed();
    cbtx.p384BestCLCert = cert;
    const auto v5{Ser(cbtx)};
    BOOST_CHECK_EQUAL(v5.size(), v4.size() + 3 + 49 + (1 + 1 + 2 * 113));
    BOOST_CHECK(std::equal(v4.begin() + 2, v4.end(), v5.begin() + 2));
    const auto read{Deser<CCbTx>(v5)};
    BOOST_CHECK(read.HasP384ChainLock());
    BOOST_CHECK_EQUAL(read.p384BestCLHeightDiff, 300U);
    BOOST_CHECK(read.p384BestCLOutput == cbtx.p384BestCLOutput);
    BOOST_CHECK(read.p384BestCLCert == cert);
    BOOST_CHECK_EQUAL(read.creditPoolBalance, 987654321);
    BOOST_CHECK(!Parses<CCbTx>({v5.begin(), v5.end() - 1}));
    // a version 4 payload followed by the appended fields is not a version 4 payload
    auto v4_with_tail{v5};
    v4_with_tail[0] = 4;
    BOOST_CHECK(!Parses<CCbTx>(v4_with_tail));
}

BOOST_AUTO_TEST_CASE(instantsend_lock)
{
    const TestQuorum quorum;
    instantsend::InstantSendLock lock;
    lock.inputs = {COutPoint{GetRandHash(), 1}, COutPoint{GetRandHash(), 0}};
    lock.txid = GetRandHash();
    lock.cycleHash = GetRandHash();
    lock.sig.Set(RandomBLSSig());
    BOOST_CHECK(!lock.IsP384());
    const auto v1{Ser(lock)};
    BOOST_CHECK_EQUAL(v1.size(), 1 + 1 + 2 * 36 + 32 + 32 + 96);
    BOOST_CHECK(Ser(Deser<instantsend::InstantSendLock>(v1)) == v1);

    const CBLSLazySignature bls_sig{lock.sig};
    lock.SetP384(quorum.Cert(1, 2));
    const auto v2{Ser(lock)};
    BOOST_CHECK_EQUAL(v2.size(), 1 + 1 + 2 * 36 + 32 + 32 + (1 + 1 + 2 * 113));
    const auto read{Deser<instantsend::InstantSendLock>(v2)};
    BOOST_CHECK(read.IsP384());
    BOOST_CHECK(read.p384Cert == lock.p384Cert);
    BOOST_CHECK(read.GetRequestId() == lock.GetRequestId());
    BOOST_CHECK(read.TriviallyValid());
    // a version 1 lock with a certificate where the signature goes, and the reverse
    auto wrong_version{v2};
    wrong_version[0] = 1;
    BOOST_CHECK(!Parses<instantsend::InstantSendLock>(wrong_version));
    wrong_version = v1;
    wrong_version[0] = 2;
    BOOST_CHECK(!Parses<instantsend::InstantSendLock>(wrong_version));

    // A lock has the form of the bytes it was read from, and keeps it: a thread that is deciding
    // about a block from before the deployment hashes and writes it as what it is
    {
        const Consensus::P384FormsScope before_the_deployment{false};
        BOOST_CHECK(read.IsP384());
        BOOST_CHECK(Ser(read) == v2);
        BOOST_CHECK(::SerializeHash(read) == ::SerializeHash(lock));
        // (what is read there is read without the forms)
        BOOST_CHECK(!Parses<instantsend::InstantSendLock>(v2));
    }

    // with the signature of the BLS quorum for the same request
    const uint256 bls_cycle_hash{GetRandHash()};
    lock.SetP384WithBLS(tvrf::LazyCertificate{lock.p384Cert}, bls_cycle_hash, bls_sig);
    const auto v3{Ser(lock)};
    BOOST_CHECK_EQUAL(v3.size(), v2.size() + 32 + 96);
    const auto both{Deser<instantsend::InstantSendLock>(v3)};
    BOOST_CHECK(both.IsP384() && both.HasBLSPart());
    BOOST_CHECK(both.p384Cert == lock.p384Cert);
    BOOST_CHECK(both.blsCycleHash == bls_cycle_hash);
    BOOST_CHECK(both.sig == bls_sig);
    BOOST_CHECK(Ser(both) == v3);
    BOOST_CHECK(!read.HasBLSPart());
    // the version says which of the two it is
    wrong_version = v3;
    wrong_version[0] = 2;
    BOOST_CHECK(!Parses<instantsend::InstantSendLock>(wrong_version));
    wrong_version = v2;
    wrong_version[0] = 3;
    BOOST_CHECK(!Parses<instantsend::InstantSendLock>(wrong_version));
    // and the certificate alone is the same lock without it
    instantsend::InstantSendLock alone{both};
    alone.SetP384(tvrf::LazyCertificate{both.p384Cert});
    BOOST_CHECK(Ser(alone) == v2);
}

BOOST_AUTO_TEST_CASE(ehf_signal)
{
    const TestQuorum quorum;
    MNHFTxPayload payload;
    payload.signal.versionBit = 9;
    payload.signal.quorumHash = GetRandHash();
    payload.signal.sig = RandomBLSSig();
    const auto v1{Ser(payload)};
    BOOST_CHECK_EQUAL(v1.size(), 1 + 1 + 32 + 96);
    BOOST_CHECK(Ser(Deser<MNHFTxPayload>(v1)) == v1);
    TxValidationState state;
    BOOST_CHECK(payload.IsTriviallyValid(state));

    payload.nVersion = MNHFTxPayload::P384_VERSION;
    payload.signal.p384Cert = quorum.Cert(0, 2);
    const auto v2{Ser(payload)};
    BOOST_CHECK_EQUAL(v2.size(), 1 + 1 + 32 + (1 + 1 + 2 * 113));
    const auto read{Deser<MNHFTxPayload>(v2)};
    BOOST_CHECK(read.IsP384());
    BOOST_CHECK(read.signal.p384Cert == payload.signal.p384Cert);
    BOOST_CHECK_EQUAL(read.signal.versionBit, 9);
    BOOST_CHECK(read.GetRequestId() == payload.GetRequestId());
    BOOST_CHECK(read.IsTriviallyValid(state));
    payload.nVersion = 3;
    BOOST_CHECK(!payload.IsTriviallyValid(state));
}

// A version 3 asset unlock has a proof of any length, and a txid that does not depend on it
BOOST_AUTO_TEST_CASE(asset_unlock)
{
    const TestQuorum quorum;
    const auto cert_bytes{Ser(quorum.Cert(0, 1))};
    const auto other_cert_bytes{Ser(quorum.Cert(1, 2))};
    const uint256 quorum_hash{GetRandHash()};

    const auto make_tx = [](const CAssetUnlockPayload& payload) {
        CMutableTransaction tx;
        tx.nVersion = 3;
        tx.nType = TRANSACTION_ASSET_UNLOCK;
        tx.vout.emplace_back(12345, CScript{} << OP_TRUE);
        SetTxPayload(tx, payload);
        return tx;
    };

    const CAssetUnlockPayload payload{7, 2000, 500, quorum_hash, CAssetUnlockPayload::SCHEME_P384_TVRF, cert_bytes};
    const auto bytes{Ser(payload)};
    BOOST_CHECK_EQUAL(bytes.size(), 1 + 8 + 4 + 4 + 32 + 1 + 1 + cert_bytes.size());
    const auto read{Deser<CAssetUnlockPayload>(bytes)};
    BOOST_CHECK(read.HasProof());
    BOOST_CHECK_EQUAL(read.getVersion(), 3);
    BOOST_CHECK_EQUAL(read.getIndex(), 7U);
    BOOST_CHECK_EQUAL(read.getSchemeId(), CAssetUnlockPayload::SCHEME_P384_TVRF);
    BOOST_CHECK(read.getProof() == cert_bytes);

    const CMutableTransaction tx{make_tx(payload)};
    BOOST_CHECK(IsAssetUnlockPayload(tx));
    BOOST_CHECK(IsAssetUnlockWithStableTxid(tx));
    BOOST_CHECK_EQUAL(GetAssetUnlockIndex(tx), 7U);
    // another certificate, another height, another quorum, another scheme: the same withdrawal, the same txid
    const CMutableTransaction resigned{make_tx({7, 2000, 501, GetRandHash(), CAssetUnlockPayload::SCHEME_P384_TVRF, other_cert_bytes})};
    const CMutableTransaction bls_proof{make_tx({7, 2000, 500, quorum_hash, CAssetUnlockPayload::SCHEME_BLS, Ser(RandomBLSSig())})};
    BOOST_CHECK(tx.GetHash() == resigned.GetHash());
    BOOST_CHECK(tx.GetHash() == bls_proof.GetHash());
    BOOST_CHECK(CTransaction{tx}.GetInstanceHash() != CTransaction{resigned}.GetInstanceHash());
    BOOST_CHECK(CTransaction{tx}.GetHash() == CTransaction{resigned}.GetHash());
    // the index, the fee and the outputs are the withdrawal
    BOOST_CHECK(tx.GetHash() != make_tx({8, 2000, 500, quorum_hash, CAssetUnlockPayload::SCHEME_P384_TVRF, cert_bytes}).GetHash());
    BOOST_CHECK(tx.GetHash() != make_tx({7, 2001, 500, quorum_hash, CAssetUnlockPayload::SCHEME_P384_TVRF, cert_bytes}).GetHash());
    CMutableTransaction other_output{tx};
    other_output.vout[0].nValue += 1;
    BOOST_CHECK(tx.GetHash() != other_output.GetHash());

    // the smallest version 3 payload, and one byte less
    CMutableTransaction smallest{make_tx({7, 2000, 500, quorum_hash, CAssetUnlockPayload::SCHEME_P384_TVRF, {}})};
    BOOST_CHECK_EQUAL(smallest.vExtraPayload.size(), ASSET_UNLOCK_PROOF_PAYLOAD_MIN_SIZE);
    BOOST_CHECK(IsAssetUnlockPayload(smallest));
    smallest.vExtraPayload.pop_back();
    BOOST_CHECK(!IsAssetUnlockPayload(smallest));

    // versions 1 and 2 are what they were: 145 bytes, and for version 2 a txid with the signing info zeroed
    const CAssetUnlockPayload v2{2, 7, 2000, 500, quorum_hash, RandomBLSSig()};
    BOOST_CHECK(!v2.HasProof());
    const CMutableTransaction v2_tx{make_tx(v2)};
    BOOST_CHECK_EQUAL(v2_tx.vExtraPayload.size(), ASSET_UNLOCK_PAYLOAD_SIZE);
    DataStream zeroed{};
    zeroed << v2_tx;
    std::fill(zeroed.end() - ASSET_UNLOCK_QUORUM_INFO_SIZE, zeroed.end(), std::byte{0});
    BOOST_CHECK(v2_tx.GetHash() == Hash(zeroed));
    BOOST_CHECK(v2_tx.GetHash() != tx.GetHash());
    const CMutableTransaction v1_tx{make_tx({1, 7, 2000, 500, quorum_hash, RandomBLSSig()})};
    BOOST_CHECK(!IsAssetUnlockWithStableTxid(v1_tx));
    BOOST_CHECK(v1_tx.GetHash() == (HashWriter{} << TX_NO_WITNESS(v1_tx)).GetHash());
}

// What travels is bytes: the same bytes as the decoded objects are written as, and decoded on request only
BOOST_AUTO_TEST_CASE(lazy_forms_are_the_bytes_of_the_decoded_forms)
{
    const TestQuorum quorum;
    const tvrf::Certificate decoded{*tvrf::BuildCertificate(3, 2, {{0, quorum.Eval(0)}, {2, quorum.Eval(2)}})};
    const tvrf::LazyCertificate lazy{decoded};
    BOOST_CHECK(Ser(lazy) == Ser(decoded));
    BOOST_CHECK(Deser<tvrf::LazyCertificate>(Ser(decoded)) == lazy);
    BOOST_CHECK(lazy.Decode() == decoded);
    BOOST_CHECK(lazy.HasShape(3, 2) && !lazy.HasShape(3, 3) && !lazy.HasShape(4, 2));
    BOOST_CHECK(lazy.SignerIndexes() == decoded.SignerIndexes());
    BOOST_CHECK(tvrf::LazyCertificate{}.IsNull() && Ser(tvrf::LazyCertificate{}) == Ser(tvrf::Certificate{}));

    const tvrf::LazyPartialEval eval{decoded.evals[1]};
    BOOST_CHECK(Ser(eval) == Ser(decoded.evals[1]));
    BOOST_CHECK(eval.Decode() == decoded.evals[1]);
    BOOST_CHECK(lazy.DecodeEval(1) == decoded.evals[1]);

    const tvrf::LazyPoints points{quorum.dealing.vvec};
    BOOST_CHECK(Ser(points) == Ser(quorum.dealing.vvec));
    BOOST_CHECK(points.Hash() == tvrf::HashVerificationVector(quorum.dealing.vvec));
    BOOST_CHECK(points.Decode() == quorum.dealing.vvec);
    BOOST_CHECK_EQUAL(HexStr(points.PointBytes(1)), quorum.dealing.vvec[1].ToString());

    // What does not decode is read all the same, and is found out when it is decoded: a point
    // that is not on the curve (about every second x has none), a prefix that is none, a scalar that is not reduced
    std::vector<uint8_t> off_curve(p384::POINT_SIZE);
    off_curve[0] = 2;
    while (p384::Point::FromCompressed(off_curve)) ++off_curve.back();
    for (const auto& [offset, bytes] : std::vector<std::pair<size_t, std::vector<uint8_t>>>{
             {0, off_curve}, {0, {5}}, {p384::POINT_SIZE + tvrf::CHALLENGE_SIZE, std::vector<uint8_t>(p384::SCALAR_SIZE, 0xff)}}) {
        for (const size_t position : {size_t{0}, size_t{1}}) {
            tvrf::LazyCertificate bad{lazy};
            std::copy(bytes.begin(), bytes.end(), bad.evals.begin() + position * tvrf::PartialEval::SIZE + offset);
            BOOST_CHECK(Deser<tvrf::LazyCertificate>(Ser(bad)) == bad);
            BOOST_CHECK(!Parses<tvrf::Certificate>(Ser(bad)));
            BOOST_CHECK(!bad.Decode());
            BOOST_CHECK(bad.DecodeEval(1 - position) == decoded.evals[1 - position]);
            // refused at the first evaluation at the cost of that one; a later one is somebody's work
            BOOST_CHECK(llmq::CheckP384Certificate(quorum.key, quorum.msg, bad) ==
                        (position == 0 ? llmq::P384CertVerdict::REFUSED : llmq::P384CertVerdict::CRAFTED));
        }
    }
    auto bad_points{Ser(quorum.dealing.vvec)};
    std::copy(off_curve.begin(), off_curve.end(), bad_points.begin() + 1 + p384::POINT_SIZE);
    const auto lazy_bad_points{Deser<tvrf::LazyPoints>(bad_points)};
    BOOST_CHECK(!lazy_bad_points.Decode());
    BOOST_CHECK(llmq::SharedP384QuorumKey(lazy_bad_points, 3) == nullptr);
    BOOST_CHECK(llmq::SharedP384QuorumKey(tvrf::LazyPoints{}, 3) == nullptr);
    BOOST_CHECK(llmq::SharedP384QuorumKey(points, tvrf::MAX_MEMBERS + 1) == nullptr);

    // the key of a vector is found by its bytes, under the id the decoded vector has
    const auto key{llmq::SharedP384QuorumKey(points, 3)};
    BOOST_REQUIRE(key != nullptr);
    BOOST_CHECK(key->Id() == quorum.key.Id());
    BOOST_CHECK(llmq::SharedP384QuorumKey(points, 3) == key);
    BOOST_CHECK(llmq::SharedP384QuorumKey(quorum.dealing.vvec, 3) == key);

    // the verdicts are those of the check on decoded forms
    BOOST_CHECK(tvrf::VerifyCertificate(quorum.key, quorum.msg, decoded));
    BOOST_CHECK(llmq::CheckP384Certificate(quorum.key, quorum.msg, lazy) == llmq::P384CertVerdict::VALID);
    BOOST_CHECK(llmq::CheckP384Certificate(quorum.key, GetRandHash(), lazy) == llmq::P384CertVerdict::REFUSED);
    const tvrf::QuorumKey four_members{quorum.dealing.vvec, 4};
    BOOST_CHECK(llmq::CheckP384Certificate(four_members, quorum.msg, lazy) == llmq::P384CertVerdict::REFUSED);
    tvrf::Certificate second_wrong{decoded};
    second_wrong.evals[1] = quorum.Eval(1);
    BOOST_CHECK(!tvrf::VerifyCertificate(quorum.key, quorum.msg, second_wrong));
    BOOST_CHECK(llmq::CheckP384Certificate(quorum.key, quorum.msg, tvrf::LazyCertificate{second_wrong}) == llmq::P384CertVerdict::CRAFTED);
    tvrf::Certificate first_wrong{decoded};
    first_wrong.evals[0] = quorum.Eval(1);
    BOOST_CHECK(llmq::CheckP384Certificate(quorum.key, quorum.msg, tvrf::LazyCertificate{first_wrong}) == llmq::P384CertVerdict::REFUSED);
}

// A certificate that verified is not verified again; one that did not is, every time
BOOST_AUTO_TEST_CASE(verified_certificates_are_remembered)
{
    const TestQuorum quorum;
    const tvrf::LazyCertificate cert{quorum.Cert(0, 1)};
    tvrf::LazyCertificate bad{cert};
    bad.evals[p384::POINT_SIZE] ^= 1;

    BOOST_CHECK(!llmq::VerifyP384Certificate(quorum.key, quorum.msg, bad));
    BOOST_CHECK(!llmq::VerifyP384Certificate(quorum.key, quorum.msg, bad));
    BOOST_CHECK(llmq::VerifyP384Certificate(quorum.key, quorum.msg, cert));
    BOOST_CHECK(llmq::VerifyP384Certificate(quorum.key, quorum.msg, cert));
    // The evaluations of a final commitment's certificate are remembered one by one, so that
    // the certificates of other signer sets have nothing new to verify where they share one.
    // In a memory of their own: other certificates neither fill it nor empty it.
    BOOST_CHECK_EQUAL(llmq::CountUnknownP384CommitmentEvals(quorum.key.Id(), quorum.msg, cert), 2U);
    BOOST_CHECK(llmq::VerifyP384CommitmentCertificate(quorum.key, quorum.msg, cert));
    BOOST_CHECK_EQUAL(llmq::CountUnknownP384CommitmentEvals(quorum.key.Id(), quorum.msg, cert), 0U);
    BOOST_CHECK_EQUAL(llmq::CountUnknownP384CommitmentEvals(quorum.key.Id(), quorum.msg, quorum.Cert(1, 2)), 2U);
    // (a member's evaluation is made with fresh randomness each time)
    BOOST_CHECK(llmq::VerifyP384Certificate(quorum.key, quorum.msg, quorum.Cert(0, 2)));
    // remembered for this quorum and this message only
    BOOST_CHECK(!llmq::VerifyP384Certificate(quorum.key, GetRandHash(), cert));
    const TestQuorum other;
    BOOST_CHECK(!llmq::VerifyP384Certificate(other.key, quorum.msg, cert));
    BOOST_CHECK(!llmq::VerifyP384Certificate(quorum.key, quorum.msg, bad));
}

BOOST_AUTO_TEST_CASE(commitment_checks_share_their_work)
{
    // One quorum key per verification vector and member count, however often it is asked for
    const TestQuorum quorum;
    const auto& vvec{quorum.key.VerificationVector()};
    const auto shared{llmq::SharedP384QuorumKey(vvec, quorum.key.Members())};
    BOOST_CHECK(shared.get() == llmq::SharedP384QuorumKey(vvec, quorum.key.Members()).get());
    BOOST_CHECK(shared->Id() == quorum.key.Id());
    BOOST_CHECK(shared.get() != llmq::SharedP384QuorumKey(vvec, quorum.key.Members() + 1).get());
    const TestQuorum other;
    BOOST_CHECK(shared.get() != llmq::SharedP384QuorumKey(other.key.VerificationVector(), other.key.Members()).get());

    // A member signature is accepted for its key, message and bytes, the first time and again
    const p384::Scalar seckey{tvrf::RandomScalar()};
    const p384::Point pubkey{p384::Point::MulGen(seckey)};
    const uint256 hash{GetRandHash()};
    const tvrf::EcdsaSig sig{tvrf::SignEcdsa(seckey, hash)};
    for (int i{0}; i < 2; ++i) {
        BOOST_CHECK(llmq::VerifyP384MemberSig(pubkey, hash, sig));
        BOOST_CHECK(!llmq::VerifyP384MemberSig(pubkey, GetRandHash(), sig));
        BOOST_CHECK(!llmq::VerifyP384MemberSig(p384::Point::MulGen(tvrf::RandomScalar()), hash, sig));
        tvrf::EcdsaSig other_sig{sig};
        other_sig.bytes[10] ^= 1;
        BOOST_CHECK(!llmq::VerifyP384MemberSig(pubkey, hash, other_sig));
    }
}

// The commitments that can be made for one quorum differ in their signers and in which members'
// evaluations their certificates hold. Each signature and each evaluation is verified once
// whatever number of commitments it is in, and only what a key holder makes anew is counted.
BOOST_AUTO_TEST_CASE(commitment_variants_cost_each_check_once)
{
    const size_t members{9};
    const size_t threshold{5};
    const tvrf::Dealing dealing{tvrf::Deal(threshold, members)};
    const tvrf::QuorumKey key{dealing.vvec, members};
    const uint256 msg{GetRandHash()};
    const tvrf::MessageContext ctx{msg};
    const uint256 key_id{llmq::P384QuorumKeyId(tvrf::LazyPoints{dealing.vvec}, members)};
    BOOST_CHECK(key_id == key.Id());

    std::vector<p384::Scalar> seckeys;
    std::vector<tvrf::PartialEval> evals;
    std::vector<llmq::P384MemberSig> sigs;
    for (size_t i{0}; i < members; ++i) {
        seckeys.push_back(tvrf::RandomScalar());
        evals.push_back(tvrf::Evaluate(dealing.shares[i], key.PublicShare(i), ctx));
        sigs.push_back({p384::Point::MulGen(seckeys[i]), tvrf::SignEcdsa(seckeys[i], msg)});
    }
    const auto cert_of{[&](uint16_t first, const std::vector<tvrf::PartialEval>& from) {
        std::vector<std::pair<uint16_t, tvrf::PartialEval>> chosen;
        for (uint16_t i{first}; i < first + threshold; ++i) chosen.emplace_back(i, from[i]);
        return tvrf::LazyCertificate{*tvrf::BuildCertificate(members, threshold, chosen)};
    }};

    // What a watcher of the DKG can relay: every signer set and every certificate made of the
    // members' own signatures and evaluations. However many, each member's costs once.
    llmq::P384CommitmentWork work;
    for (uint16_t first{0}; first + threshold <= members; ++first) {
        const auto cert{cert_of(first, evals)};
        const Span<const llmq::P384MemberSig> signers{Span{sigs}.first(first + threshold)};
        const llmq::P384CommitmentWork before{work};
        const size_t new_evals{llmq::CountUnknownP384CommitmentEvals(key_id, msg, cert)};
        const size_t new_sigs{llmq::CountUnknownP384MemberSigs(signers, msg)};
        BOOST_CHECK_EQUAL(new_evals, first == 0 ? threshold : 1);
        BOOST_CHECK_EQUAL(new_sigs, first == 0 ? threshold : 1);
        BOOST_CHECK(llmq::VerifyP384MemberSigs(signers, msg, &work));
        BOOST_CHECK(llmq::VerifyP384CommitmentCertificate(key, msg, cert, &work));
        BOOST_CHECK_EQUAL(work.evals - before.evals, new_evals);
        BOOST_CHECK_EQUAL(work.member_sigs - before.member_sigs, new_sigs);
        // and nothing the second time
        BOOST_CHECK(llmq::VerifyP384MemberSigs(signers, msg, &work));
        BOOST_CHECK(llmq::VerifyP384CommitmentCertificate(key, msg, cert, &work));
        BOOST_CHECK_EQUAL(work.evals - before.evals, new_evals);
    }
    BOOST_CHECK_EQUAL(work.evals, members);
    BOOST_CHECK_EQUAL(work.member_sigs, members);
    // Between a commitment's relay and its block the certificates of other traffic go through
    // the memories they share. What was verified for the commitment is not in those: the block
    // costs nothing, with no record of the quorum's work at hand (block validation has none)
    llmq::P384ForgetCertificateChecks();
    {
        llmq::P384CommitmentWork in_block;
        const auto cert{cert_of(0, evals)};
        BOOST_CHECK_EQUAL(llmq::CountUnknownP384CommitmentEvals(key_id, msg, cert), 0U);
        BOOST_CHECK_EQUAL(llmq::CountUnknownP384MemberSigs(sigs, msg), 0U);
        BOOST_CHECK(llmq::VerifyP384MemberSigs(sigs, msg, &in_block));
        BOOST_CHECK(llmq::VerifyP384CommitmentCertificate(key, msg, cert, &in_block));
        BOOST_CHECK_EQUAL(in_block.evals, 0U);
        BOOST_CHECK_EQUAL(in_block.member_sigs, 0U);
        int verified{0};
        const uint256 check_id{GetRandHash()};
        BOOST_CHECK(llmq::P384CheckCommitmentOnce(check_id, [&] { ++verified; return true; }));
        llmq::P384ForgetCertificateChecks();
        BOOST_CHECK(llmq::P384CheckCommitmentOnce(check_id, [&] { ++verified; return true; }));
        BOOST_CHECK_EQUAL(verified, 1);
    }
    // What was counted for the quorum stays counted when every memory has lost it: it is
    // neither verified nor counted a second time
    llmq::P384ForgetChecks();
    {
        const auto cert{cert_of(0, evals)};
        BOOST_CHECK_EQUAL(llmq::CountUnknownP384CommitmentEvals(key_id, msg, cert), threshold);
        BOOST_CHECK_EQUAL(llmq::CountUnknownP384CommitmentEvals(key_id, msg, cert, &work), 0U);
        BOOST_CHECK_EQUAL(llmq::CountUnknownP384MemberSigs(sigs, msg), members);
        BOOST_CHECK_EQUAL(llmq::CountUnknownP384MemberSigs(sigs, msg, &work), 0U);
        BOOST_CHECK(llmq::VerifyP384MemberSigs(sigs, msg, &work));
        BOOST_CHECK(llmq::VerifyP384CommitmentCertificate(key, msg, cert, &work));
        BOOST_CHECK_EQUAL(work.evals, members);
        BOOST_CHECK_EQUAL(work.member_sigs, members);
    }
    // so the watcher never comes near what a quorum's relayed commitments may cost, and the
    // commitment of an honest aggregator, made of the same parts, is verified whenever it comes
    BOOST_CHECK(llmq::CQuorumBlockProcessor::CanAffordP384Work(work, {}, members));
    BOOST_CHECK(llmq::CQuorumBlockProcessor::CanAffordP384Work({}, work, members));

    // One that fails is not remembered and not counted, and what passed next to it is
    {
        const llmq::P384CommitmentWork before{work};
        auto bad_evals{evals};
        bad_evals[2] = tvrf::Evaluate(dealing.shares[3], key.PublicShare(3), ctx);
        const auto bad_cert{cert_of(0, bad_evals)};
        BOOST_CHECK_EQUAL(llmq::CountUnknownP384CommitmentEvals(key_id, msg, bad_cert, &work), 1U);
        BOOST_CHECK(!llmq::VerifyP384CommitmentCertificate(key, msg, bad_cert, &work));
        BOOST_CHECK_EQUAL(llmq::CountUnknownP384CommitmentEvals(key_id, msg, bad_cert, &work), 1U);
        auto bad_sigs{sigs};
        bad_sigs[4].sig = tvrf::SignEcdsa(seckeys[5], msg);
        BOOST_CHECK(!llmq::VerifyP384MemberSigs(bad_sigs, msg, &work));
        BOOST_CHECK_EQUAL(llmq::CountUnknownP384MemberSigs(bad_sigs, msg, &work), 1U);
        BOOST_CHECK_EQUAL(work.evals, before.evals);
        BOOST_CHECK_EQUAL(work.member_sigs, before.member_sigs);
        // under another message, quorum key or member an evaluation is another check
        BOOST_CHECK_EQUAL(llmq::CountUnknownP384CommitmentEvals(key_id, GetRandHash(), cert_of(0, evals)), threshold);
        BOOST_CHECK_EQUAL(llmq::CountUnknownP384CommitmentEvals(GetRandHash(), msg, cert_of(0, evals)), threshold);
        BOOST_CHECK(!llmq::VerifyP384CommitmentCertificate(tvrf::QuorumKey{dealing.vvec, members + 1}, msg, cert_of(0, evals)));
    }

    // Members can sign and evaluate again, with other bytes each time. That is counted, up to
    // twice the quorum's size of each; then no relayed commitment with a new one is verified.
    size_t rounds{0};
    while (true) {
        auto again{evals};
        auto signed_again{sigs};
        for (size_t i{0}; i < threshold; ++i) {
            again[i] = tvrf::Evaluate(dealing.shares[i], key.PublicShare(i), ctx);
            signed_again[i].sig = tvrf::SignEcdsa(seckeys[i], msg);
        }
        const auto cert{cert_of(0, again)};
        const llmq::P384CommitmentWork unverified{llmq::CountUnknownP384MemberSigs(signed_again, msg, &work),
                                                  llmq::CountUnknownP384CommitmentEvals(key_id, msg, cert, &work), {}};
        BOOST_CHECK_EQUAL(unverified.evals, threshold);
        BOOST_CHECK_EQUAL(unverified.member_sigs, threshold);
        if (!llmq::CQuorumBlockProcessor::CanAffordP384Work(work, unverified, members)) break;
        BOOST_CHECK(llmq::VerifyP384MemberSigs(signed_again, msg, &work));
        BOOST_CHECK(llmq::VerifyP384CommitmentCertificate(key, msg, cert, &work));
        ++rounds;
    }
    BOOST_CHECK_EQUAL(rounds, (2 * members - members) / threshold);
    BOOST_CHECK(work.evals <= 2 * members && work.member_sigs <= 2 * members);
    // what is known already is still taken
    BOOST_CHECK(llmq::CQuorumBlockProcessor::CanAffordP384Work(work, {}, members));
}

// The verdicts that a quorum gives certificates, for the cases of a file that the Python
// statement of the same rule reads too (test_framework/tvrf.py, test_certificate_verdicts): a
// certificate of the lowest valid signers, of signers that are not valid members, with a signer
// beyond the members, under the vector of another commitment of the same quorum hash before and
// after it was remembered under its own, and with a signer set that is not canonically encoded.
BOOST_AUTO_TEST_CASE(certificate_verdicts_agree_with_python)
{
    const UniValue cases{read_json(json_tests::p384_certificate_verdicts)};
    BOOST_REQUIRE_EQUAL(cases.size(), 15U);
    for (size_t n{0}; n < cases.size(); ++n) {
        const UniValue& test{cases[n]};
        const std::string name{test["name"].get_str()};
        const size_t size{static_cast<size_t>(test["size"].getInt<int>())};
        const size_t members{static_cast<size_t>(test["members"].getInt<int>())};
        const std::string valid_members{test["valid_members"].get_str()};
        const auto vvec_bytes{ParseHex(test["vvec"].get_str())};
        std::vector<p384::Point> vvec;
        for (size_t at{0}; at < vvec_bytes.size(); at += p384::POINT_SIZE) {
            const auto point{p384::Point::FromCompressed(Span{vvec_bytes}.subspan(at, p384::POINT_SIZE))};
            BOOST_REQUIRE(point);
            vvec.push_back(*point);
        }
        BOOST_REQUIRE_EQUAL(vvec.size(), static_cast<size_t>(test["threshold"].getInt<int>()));
        const auto key{llmq::SharedP384QuorumKey(tvrf::LazyPoints{vvec}, size)};
        BOOST_REQUIRE(key != nullptr);
        const auto msg_bytes{ParseHex(test["msg"].get_str())};
        BOOST_REQUIRE_EQUAL(msg_bytes.size(), 32U);
        const uint256 msg{Span<const unsigned char>{msg_bytes}};

        bool valid{false};
        const auto cert_bytes{ParseHex(test["certificate"].get_str())};
        if (Parses<tvrf::LazyCertificate>(cert_bytes)) {
            const auto cert{Deser<tvrf::LazyCertificate>(cert_bytes)};
            // CQuorum::VerifyP384: every signer is a valid member of the quorum
            const auto signers{cert.SignerIndexes()};
            valid = std::ranges::all_of(signers, [&](uint16_t index) { return index < members && valid_members[index] == '1'; }) &&
                    llmq::CheckP384Certificate(*key, msg, cert) == llmq::P384CertVerdict::VALID;
        }
        BOOST_CHECK_MESSAGE(valid == test["valid"].get_bool(), name);
    }
}

// The checks are shared out between threads, every one is made, and one that fails fails all
BOOST_AUTO_TEST_CASE(checks_run_on_several_threads)
{
    for (const size_t count : {size_t{0}, size_t{1}, size_t{3}, size_t{8}, size_t{100}}) {
        std::vector<std::atomic<int>> made(count);
        BOOST_CHECK(llmq::P384CheckAll(count, [&](size_t i, size_t thread) { ++made[i]; return thread < llmq::P384_CHECK_THREADS; }));
        BOOST_CHECK(std::ranges::all_of(made, [](const auto& n) { return n == 1; }));
        if (count == 0) continue;
        std::atomic<int> failed{0};
        BOOST_CHECK(!llmq::P384CheckAll(count, [&](size_t i, size_t) { if (i == count / 2) { ++failed; return false; } return true; }));
        BOOST_CHECK_EQUAL(failed, 1);
        // the first check is made before any other: if it fails, it is the only one made
        std::atomic<int> all{0};
        BOOST_CHECK(!llmq::P384CheckAll(count, [&](size_t i, size_t) { ++all; return i != 0; }));
        BOOST_CHECK_EQUAL(all, 1);
    }
}

BOOST_AUTO_TEST_SUITE_END()

// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/commitment.h>

#include <evo/deterministicmns.h>
#include <llmq/p384_cert.h>
#include <llmq/utils.h>
#include <util/helpers.h>
#include <util/std23.h>

#include <chainparams.h>
#include <checkqueue.h>
#include <consensus/validation.h>
#include <deploymentstatus.h>
#include <hash.h>
#include <logging.h>
#include <validation.h>

#include <algorithm>
#include <ranges>

namespace llmq
{

CFinalCommitment::CFinalCommitment(const Consensus::LLMQParams& params, const uint256& _quorumHash) :
        llmqType(params.type),
        quorumHash(_quorumHash),
        signers(params.size),
        validMembers(params.size)
{
}

bool CFinalCommitment::VerifySignatureAsync(const llmq::UtilParameters& util_params,
                                            CCheckQueueControl<utils::BlsCheck>* queue_control,
                                            const BLSScheme scheme, P384CommitmentWork* p384_work) const
{
    const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
    if (!llmq_params_opt.has_value()) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid llmqType=%d\n", quorumHash.ToString(),
                 std23::to_underlying(llmqType));
        return false;
    }
    const auto& llmq_params = llmq_params_opt.value();

    // Reachable directly from CQuorumBlockProcessor::ProcessBlock(), not only via Verify(), so
    // repeat its parentless-base check here.
    if (util_params.m_base_index->pprev == nullptr) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] parentless quorum base block\n", quorumHash.ToString());
        return false;
    }

    if (IsP384()) {
        return VerifyP384Signatures(util_params, p384_work);
    }

    auto members = utils::GetAllQuorumMembers(llmqType, util_params);
    if (llmq_params.is_single_member() && members.empty()) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] no quorum members\n", quorumHash.ToString());
        return false;
    }

    uint256 commitmentHash = BuildCommitmentHash(llmq_params.type, quorumHash, validMembers, quorumPublicKey,
                                                 quorumVvecHash, scheme);
    if (LogAcceptDebug(BCLog::LLMQ)) {
        std::stringstream ss3;
        for (const auto& mn : members) {
            ss3 << mn->proTxHash.ToString().substr(0, 4) << " | ";
        }
        LogPrint(BCLog::LLMQ, "CFinalCommitment::%s members[%s] quorumPublicKey[%s] commitmentHash[%s]\n", __func__,
                 ss3.str(), quorumPublicKey.ToString(), commitmentHash.ToString());
    }
    if (llmq_params.is_single_member()) {
        LogPrintf("pubkey operator: %s\n", members[0]->pdmnState->OperatorKey().ToString());
        if (!membersSig.VerifyInsecure(members[0]->pdmnState->pubKeyOperator.Get(), commitmentHash, scheme)) {
            LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid member signature\n", quorumHash.ToString());
            return false;
        }
    } else {
        std::vector<CBLSPublicKey> memberPubKeys;
        for (const auto i : util::irange(members.size())) {
            if (!signers[i]) {
                continue;
            }
            memberPubKeys.emplace_back(members[i]->pdmnState->pubKeyOperator.Get());
        }
        std::string members_id_string{
            strprintf("CFinalCommitment -- q[%s] invalid aggregated members signature", quorumHash.ToString())};
        if (queue_control) {
            std::vector<utils::BlsCheck> vChecks;
            vChecks.emplace_back(membersSig, memberPubKeys, commitmentHash, members_id_string, scheme);
            queue_control->Add(std::move(vChecks));
        } else {
            if (!membersSig.VerifySecureAggregated(memberPubKeys, commitmentHash, scheme)) {
                LogPrint(BCLog::LLMQ, "%s\n", members_id_string);
                return false;
            }
        }
    }
    std::string qsig_id_string{strprintf("CFinalCommitment -- q[%s] invalid quorum signature", quorumHash.ToString())};
    if (queue_control) {
        std::vector<utils::BlsCheck> vChecks;
        std::vector<CBLSPublicKey> public_keys;
        public_keys.push_back(quorumPublicKey);
        vChecks.emplace_back(quorumSig, public_keys, commitmentHash, qsig_id_string, scheme);
        queue_control->Add(std::move(vChecks));
    } else {
        if (!quorumSig.VerifyInsecure(quorumPublicKey, commitmentHash, scheme)) {
            LogPrint(BCLog::LLMQ, "%s\n", qsig_id_string);
            return false;
        }
    }
    return true;
}


bool CFinalCommitment::HasP384Layout(const llmq::UtilParameters& util_params) const
{
    const auto llmq_params{Params().GetLLMQ(llmqType)};
    return llmq_params && IsP384() && util_params.m_base_index->pprev != nullptr && VerifySizes(*llmq_params) &&
           p384Vvec.size() == static_cast<size_t>(llmq_params->threshold) &&
           p384MembersSigs.size() == static_cast<size_t>(CountSigners());
}

std::optional<std::vector<P384MemberSig>> CFinalCommitment::P384SignerSigs(const llmq::UtilParameters& util_params) const
{
    const auto members{utils::GetAllQuorumMembers(llmqType, util_params)};
    std::vector<P384MemberSig> sigs;
    sigs.reserve(p384MembersSigs.size());
    for (const auto i : util::irange(signers.size())) {
        if (!signers[i]) continue;
        const auto key{i < members.size() ? members[i]->pdmnState->pubKeyOperatorP384.Get() : std::nullopt};
        if (!key) {
            LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] signer %d has no P-384 operator key\n", quorumHash.ToString(), i);
            return std::nullopt;
        }
        sigs.push_back({*key, p384MembersSigs[sigs.size()]});
    }
    return sigs;
}

std::optional<P384CommitmentWork> CFinalCommitment::UnverifiedP384Work(const llmq::UtilParameters& util_params,
                                                                       const P384CommitmentWork* spent) const
{
    if (!HasP384Layout(util_params)) return std::nullopt;
    const auto sigs{P384SignerSigs(util_params)};
    if (!sigs) return std::nullopt;
    const uint256 commitment_hash{BuildP384CommitmentHash(llmqType, quorumHash, validMembers, p384Vvec.PointBytes(0), quorumVvecHash)};
    return P384CommitmentWork{
        .member_sigs = CountUnknownP384MemberSigs(*sigs, commitment_hash, spent),
        .evals = CountUnknownP384CommitmentEvals(P384QuorumKeyId(p384Vvec, signers.size()), commitment_hash, p384QuorumCert, spent),
        .passed = {},
    };
}

bool CFinalCommitment::VerifyP384Signatures(const llmq::UtilParameters& util_params, P384CommitmentWork* work) const
{
    const auto llmq_params{Params().GetLLMQ(llmqType)};
    // Verify() has checked the sizes; this is also reached without it, so check what is used below.
    if (!HasP384Layout(util_params)) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] malformed P-384 commitment\n", quorumHash.ToString());
        return false;
    }

    // The members and their operator keys follow from quorumHash, so the result depends only on
    // the commitment's bytes. A commitment is checked when relayed, when mined and when connected.
    const uint256 check_id{(HashWriter{} << std::string{"p384-commitment"} << *this).GetHash()};
    return P384CheckCommitmentOnce(check_id, [&] {
        const uint256 commitment_hash{BuildP384CommitmentHash(llmqType, quorumHash, validMembers, p384Vvec.PointBytes(0), quorumVvecHash)};
        const auto sigs{P384SignerSigs(util_params)};
        if (!sigs || !VerifyP384MemberSigs(*sigs, commitment_hash, work)) {
            LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid P-384 signature of a member\n", quorumHash.ToString());
            return false;
        }

        const auto quorum_key{SharedP384QuorumKey(p384Vvec, static_cast<size_t>(llmq_params->size))};
        if (quorum_key == nullptr || !VerifyP384CommitmentCertificate(*quorum_key, commitment_hash, p384QuorumCert, work)) {
            LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid P-384 quorum certificate\n", quorumHash.ToString());
            return false;
        }
        return true;
    });
}

bool CFinalCommitment::P384FormsDecode() const
{
    const uint256 check_id{(HashWriter{} << std::string{"p384-commitment-forms"} << p384Vvec << p384QuorumCert).GetHash()};
    return P384CheckCommitmentOnce(check_id, [&] { return p384Vvec.Decode().has_value() && p384QuorumCert.Decode().has_value(); });
}

bool CFinalCommitment::Verify(const llmq::UtilParameters& util_params, const std::optional<BLSScheme> sig_scheme,
                              P384CommitmentWork* p384_work) const
{
    const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
    if (!llmq_params_opt.has_value()) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid llmqType=%d\n", quorumHash.ToString(), std23::to_underlying(llmqType));
        return false;
    }
    const auto& llmq_params = llmq_params_opt.value();

    // A quorum base block must have a parent; genesis can never host a quorum. quorumHash is
    // attacker-supplied (a mined commitment or an unsolicited qfcommit), and the members lookup
    // below dereferences m_base_index->pprev, so reject it explicitly here.
    if (util_params.m_base_index->pprev == nullptr) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] parentless quorum base block\n", quorumHash.ToString());
        return false;
    }

    const uint16_t expected_nversion{
        CFinalCommitment::GetVersion(llmqType, IsQuorumRotationEnabled(llmq_params, util_params.m_base_index),
                                     DeploymentActiveAfter(util_params.m_base_index, util_params.m_chainman.GetConsensus(),
                                                           Consensus::DEPLOYMENT_V19))};
    if (nVersion == 0 || nVersion != expected_nversion) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid nVersion=%d expected=%d\n", quorumHash.ToString(), nVersion, expected_nversion);
        return false;
    }

    if (util_params.m_base_index->GetBlockHash() != quorumHash) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid quorumHash\n", quorumHash.ToString());
        return false;
    }

    if ((util_params.m_base_index->nHeight % llmq_params.dkgInterval) != quorumIndex) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid quorumIndex=%d\n", quorumHash.ToString(), quorumIndex);
        return false;
    }

    if (!VerifySizes(llmq_params)) {
        return false;
    }

    if (CountValidMembers() < llmq_params.minSize) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid validMembers count. validMembersCount=%d\n", quorumHash.ToString(), CountValidMembers());
        return false;
    }
    if (CountSigners() < llmq_params.minSize) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid signers count. signersCount=%d\n", quorumHash.ToString(), CountSigners());
        return false;
    }
    if (IsP384()) {
        if (p384Vvec.size() != static_cast<size_t>(llmq_params.threshold)) {
            LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid P-384 verification vector length %d\n", quorumHash.ToString(), p384Vvec.size());
            return false;
        }
        if (p384MembersSigs.size() != static_cast<size_t>(CountSigners())) {
            LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] %d P-384 member signatures for %d signers\n", quorumHash.ToString(), p384MembersSigs.size(), CountSigners());
            return false;
        }
        if (!p384QuorumCert.HasShape(static_cast<size_t>(llmq_params.size), static_cast<size_t>(llmq_params.threshold))) {
            LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid P-384 quorum certificate shape\n", quorumHash.ToString());
            return false;
        }
        for (const auto i : util::irange(p384QuorumCert.signers.size())) {
            // The certificate is made from the shares of members that signed the commitment
            if (p384QuorumCert.signers[i] && !(signers[i] && validMembers[i])) {
                LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] P-384 quorum certificate from non-signer %d\n", quorumHash.ToString(), i);
                return false;
            }
        }
    } else {
    if (!quorumPublicKey.IsValid()) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid quorumPublicKey\n", quorumHash.ToString());
        return false;
    }
    if (!llmq_params.is_single_member() && quorumVvecHash.IsNull()) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid quorumVvecHash\n", quorumHash.ToString());
        return false;
    }
    if (!membersSig.IsValid()) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid membersSig\n", quorumHash.ToString());
        return false;
    }
    if (!quorumSig.IsValid()) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid vvecSig\n", quorumHash.ToString());
        return false;
    }
    }
    auto members = utils::GetAllQuorumMembers(llmqType, util_params);
    if (LogAcceptDebug(BCLog::LLMQ)) {
        std::stringstream ss;
        std::stringstream ss2;
        for (const auto i : util::irange(llmq_params.size)) {
            ss << "v[" << i << "]=" << validMembers[i];
            ss2 << "s[" << i << "]=" << signers[i];
        }
        LogPrint(BCLog::LLMQ, "CFinalCommitment::%s mns[%d] validMembers[%s] signers[%s]\n", __func__, members.size(), ss.str(), ss2.str());
    }

    for (const auto i : std::views::iota(members.size(), static_cast<size_t>(llmq_params.size))) {
        if (validMembers[i]) {
            LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid validMembers bitset. bit %d should not be set\n", quorumHash.ToString(), i);
            return false;
        }
        if (signers[i]) {
            LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid signers bitset. bit %d should not be set\n", quorumHash.ToString(), i);
            return false;
        }
    }

    if (sig_scheme && !VerifySignatureAsync(util_params, /*queue_control=*/nullptr, *sig_scheme, p384_work)) {
        return false;
    }
    if (!sig_scheme && IsP384() && !P384FormsDecode()) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] a point or scalar of the P-384 commitment is not a valid encoding\n", quorumHash.ToString());
        return false;
    }

    LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] VALID QUORUM\n", quorumHash.ToString());

    return true;
}

bool CFinalCommitment::VerifyNull() const
{
    const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
    if (!llmq_params_opt.has_value()) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s]invalid llmqType=%d\n", quorumHash.ToString(), std23::to_underlying(llmqType));
        return false;
    }

    if (!IsNull() || !VerifySizes(llmq_params_opt.value())) {
        return false;
    }

    return true;
}

bool CFinalCommitment::VerifySizes(const Consensus::LLMQParams& params) const
{
    if (signers.size() != static_cast<size_t>(params.size)) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid signers.size=%d\n", quorumHash.ToString(), signers.size());
        return false;
    }
    if (validMembers.size() != static_cast<size_t>(params.size)) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- q[%s] invalid validMembers.size=%d\n", quorumHash.ToString(),
                 validMembers.size());
        return false;
    }
    return true;
}

bool CheckLLMQCommitment(const llmq::UtilParameters& util_params, const CFinalCommitmentTxPayload& qcTx, TxValidationState& state)
{
    const auto& llmq_params_opt = Params().GetLLMQ(qcTx.commitment.llmqType);
    if (!llmq_params_opt.has_value()) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- h[%d] GetLLMQ failed for llmqType[%d]\n",
                 util_params.m_base_index->nHeight, std23::to_underlying(qcTx.commitment.llmqType));
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-qc-commitment-type");
    }
    if (Consensus::IsLLMQTypeP384(qcTx.commitment.llmqType) &&
        !util_params.m_chainman.IsQuorumTypeEnabled(qcTx.commitment.llmqType, util_params.m_base_index)) {
        // Before the DKG stage a P-384 quorum type is as unknown as where it does not exist. The
        // rules for the number of commitments in a block look at enabled types only, so without
        // this a commitment of the type, null or not, would be accepted there.
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-qc-commitment-type");
    }

    if (LogAcceptDebug(BCLog::LLMQ)) {
        // Clamp to validMembers.size() because the wire-format DYNBITSET may be smaller than
        // llmq_params.size for malformed payloads; VerifySizes() below catches the mismatch.
        std::stringstream ss;
        const auto log_size = std::min<size_t>(llmq_params_opt->size, qcTx.commitment.validMembers.size());
        for (const auto i : util::irange(log_size)) {
            ss << "v[" << i << "]=" << qcTx.commitment.validMembers[i];
        }
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- %s llmqType[%d] validMembers[%s] signers[]\n", __func__,
                                 int(qcTx.commitment.llmqType), ss.str());
    }

    if (qcTx.nVersion == 0 || qcTx.nVersion > CFinalCommitmentTxPayload::CURRENT_VERSION) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- h[%d] invalid qcTx.nVersion[%d]\n",
                 util_params.m_base_index->nHeight, qcTx.nVersion);
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-qc-version");
    }

    if (qcTx.nHeight != static_cast<uint32_t>(util_params.m_base_index->nHeight + 1)) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- h[%d] invalid qcTx.nHeight[%d]\n", util_params.m_base_index->nHeight,
                 qcTx.nHeight);
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-qc-height");
    }

    const CBlockIndex* pQuorumBaseBlockIndex =
        WITH_LOCK(::cs_main, return util_params.m_chainman.m_blockman.LookupBlockIndex(qcTx.commitment.quorumHash));
    if (pQuorumBaseBlockIndex == nullptr) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-qc-quorum-hash");
    }

    if (pQuorumBaseBlockIndex != util_params.m_base_index->GetAncestor(pQuorumBaseBlockIndex->nHeight)) {
        // not part of active chain
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-qc-quorum-hash");
    }

    if (qcTx.commitment.IsNull()) {
        if (!qcTx.commitment.VerifyNull()) {
            LogPrint(BCLog::LLMQ, "CFinalCommitment -- h[%d] invalid qcTx.commitment[%s] VerifyNull failed\n",
                     util_params.m_base_index->nHeight, qcTx.commitment.quorumHash.ToString());
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-qc-invalid-null");
        }
        return true;
    }

    if (!qcTx.commitment.Verify(util_params.replace_index(pQuorumBaseBlockIndex), std::nullopt)) {
        LogPrint(BCLog::LLMQ, "CFinalCommitment -- h[%d] invalid qcTx.commitment[%s] Verify failed\n",
                 util_params.m_base_index->nHeight, qcTx.commitment.quorumHash.ToString());
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-qc-invalid");
    }

    LogPrint(BCLog::LLMQ, "CFinalCommitment -- h[%d] CheckLLMQCommitment VALID\n", util_params.m_base_index->nHeight);

    return true;
}

uint256 BuildP384CommitmentHash(Consensus::LLMQType llmqType, const uint256& blockHash, const std::vector<bool>& validMembers,
                                Span<const uint8_t> pubkey_bytes, const uint256& vvecHash)
{
    HashWriter hw{};
    hw << llmqType;
    hw << blockHash;
    hw << DYNBITSET(validMembers);
    hw << pubkey_bytes;
    hw << vvecHash;
    return hw.GetHash();
}

uint256 BuildP384CommitmentHash(Consensus::LLMQType llmqType, const uint256& blockHash,
                                const std::vector<bool>& validMembers, const p384::Point& pubKey, const uint256& vvecHash)
{
    return BuildP384CommitmentHash(llmqType, blockHash, validMembers, pubKey.ToCompressed(), vvecHash);
}

uint256 BuildCommitmentHash(Consensus::LLMQType llmqType, const uint256& blockHash,
                            const std::vector<bool>& validMembers, const CBLSPublicKey& pubKey, const uint256& vvecHash,
                            const BLSScheme pubkey_scheme)
{
    HashWriter hw{};
    hw << llmqType;
    hw << blockHash;
    hw << DYNBITSET(validMembers);
    pubKey.Serialize(hw, pubkey_scheme);
    hw << vvecHash;
    return hw.GetHash();
}

} // namespace llmq

// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <active/dkgsession.h>

#include <active/masternode.h>
#include <evo/deterministicmns.h>
#include <llmq/blockprocessor.h>
#include <llmq/commitment.h>
#include <llmq/debug.h>
#include <llmq/dkgsessionhandler.h>
#include <llmq/dkgsessionmgr.h>
#include <llmq/utils.h>
#include <masternode/meta.h>
#include <util/helpers.h>

#include <chain.h>
#include <chainparams.h>
#include <deploymentstatus.h>
#include <hash.h>
#include <validation.h>

#include <cxxtimer.hpp>

namespace llmq {
namespace {
//! About a week of mainnet blocks
constexpr int SIGNING_HISTORY_WINDOW{4032};
constexpr int SIGNING_HISTORY_MIN_COMMITMENTS{6};
} // anonymous namespace

std::pair<int, int> CountSignedCommitments(const SigningRecords& records, const CDeterministicMNList& mn_list,
                                           const uint256& proTxHash)
{
    auto it = records.find(proTxHash);
    const auto dmn = mn_list.GetMN(proTxHash);
    if (it == records.end() || !dmn) {
        return {0, 0};
    }
    const int cutoff{std::max(dmn->pdmnState->nRegisteredHeight, dmn->pdmnState->nPoSeRevivedHeight)};
    int valid{0}, signed_count{0};
    for (const auto& record : it->second) {
        if (record.quorum_height > cutoff) {
            ++valid;
            signed_count += record.signed_commitment;
        }
    }
    return {valid, signed_count};
}

bool HasInsufficientSigningHistory(int valid, int signed_count)
{
    return valid >= SIGNING_HISTORY_MIN_COMMITMENTS && 4 * signed_count <= valid;
}

Uint256HashMap<std::pair<int, int>> SelectSigningHistoryVotes(const SigningRecords& records,
                                                              const CDeterministicMNList& mn_list,
                                                              const std::vector<uint256>& candidates, size_t min_size)
{
    Uint256HashMap<std::pair<int, int>> votes;
    for (const auto& proTxHash : candidates) {
        if (const auto counts = CountSignedCommitments(records, mn_list, proTxHash);
            HasInsufficientSigningHistory(counts.first, counts.second)) {
            votes.emplace(proTxHash, counts);
        }
    }
    if (!votes.empty() && candidates.size() - votes.size() < min_size) {
        LogPrint(BCLog::LLMQ_DKG,
                 "%s -- dropping %d signing-history votes: they would leave %d of %d members, below minSize %d\n",
                 __func__, votes.size(), candidates.size() - votes.size(), candidates.size(), min_size);
        votes.clear();
    }
    return votes;
}

ActiveDKGSession::ActiveDKGSession(CBLSWorker& bls_worker, CDeterministicMNManager& dmnman, CDKGDebugManager& dkgdbgman,
                                   CDKGSessionManager& qdkgsman, CMasternodeMetaMan& mn_metaman,
                                   const CQuorumBlockProcessor& qblockman, CQuorumSnapshotManager& qsnapman,
                                   const CActiveMasternodeManager& mn_activeman,
                                   const ChainstateManager& chainman, const CSporkManager& sporkman,
                                   const CBlockIndex* base_block_index, const Consensus::LLMQParams& llmq_params) :
    CDKGSession(bls_worker, dmnman, dkgdbgman, qdkgsman, qsnapman, chainman, base_block_index, llmq_params),
    m_mn_metaman{mn_metaman},
    m_qblockman{qblockman},
    m_mn_activeman{mn_activeman},
    m_sporkman{sporkman}
{
}

ActiveDKGSession::~ActiveDKGSession() = default;

std::optional<CDKGContribution> ActiveDKGSession::Contribute()
{
    if (!AreWeMember()) {
        return std::nullopt;
    }

    assert(params.threshold > 1); // we should not get there with single-node-quorums

    CDKGLogger logger(*this, __func__, __LINE__);

    cxxtimer::Timer t1(true);
    logger.Batch("generating contributions");
    if (IsP384()) {
        if (!HaveRegisteredP384Key()) {
            logger.Batch("this masternode's P-384 operator key is not configured or not the registered one, not contributing");
            return std::nullopt;
        }
        m_p384_dealing = tvrf::Deal(params.threshold, members.size());
    } else
    if (ShouldSimulateError(DKGError::type::CONTRIBUTION_CLONE)) {
        // Derive the contribution from the quorum alone, so every member simulating this deals the same
        // contribution, as if it had copied another member's
        logger.Batch("dealing a cloned contribution");
        std::vector<CBLSSecretKey> svec(params.threshold);
        vvecContribution = std::make_shared<std::vector<CBLSPublicKey>>();
        for (const auto i : util::irange(svec.size())) {
            uint256 seed{::SerializeHash(std::make_pair(m_quorum_base_block_index->GetBlockHash(), static_cast<uint32_t>(i)))};
            *seed.begin() = 0; // keep it below the group order
            svec[i] = CBLSSecretKey{Span{seed}};
            vvecContribution->emplace_back(svec[i].GetPublicKey());
        }
        m_sk_contributions.resize(memberIds.size());
        for (const auto i : util::irange(memberIds.size())) {
            m_sk_contributions[i].SecretKeyShare(svec, memberIds[i]);
        }
    } else if (!blsWorker.GenerateContributions(params.threshold, memberIds, vvecContribution, m_sk_contributions)) {
        // this should never happen actually
        logger.Batch("GenerateContributions failed");
        return std::nullopt;
    }
    logger.Batch("generated contributions. time=%d", t1.count());
    logger.Flush();

    return SendContributions();
}

std::optional<CDKGContribution> ActiveDKGSession::SendContributions()
{
    CDKGLogger logger(*this, __func__, __LINE__);

    assert(AreWeMember());

    logger.Batch("sending contributions");

    if (ShouldSimulateError(DKGError::type::CONTRIBUTION_OMIT)) {
        logger.Batch("omitting");
        return std::nullopt;
    }

    if (IsP384()) {
        logger.Flush();
        return SendP384Contributions();
    }

    CDKGContribution qc;
    qc.llmqType = params.type;
    qc.quorumHash = m_quorum_base_block_index->GetBlockHash();
    qc.proTxHash = myProTxHash;
    qc.vvec = vvecContribution;

    cxxtimer::Timer t1(true);
    qc.contributions = std::make_shared<CBLSIESMultiRecipientObjects<CBLSSecretKey>>();
    qc.contributions->InitEncrypt(members.size());

    for (const auto i : util::irange(members.size())) {
        const auto& m = members[i];
        CBLSSecretKey skContrib = m_sk_contributions[i];

        if (i != myIdx && ShouldSimulateError(DKGError::type::CONTRIBUTION_LIE)) {
            logger.Batch("lying for %s", m->dmn->proTxHash.ToString());
            skContrib.MakeNewKey();
        }

        if (i != myIdx && ShouldSimulateError(DKGError::type::CONTRIBUTION_INVALID)) {
            // Deliver a share that decrypts to an all-zero (structurally invalid)
            // CBLSSecretKey on the recipient. Used to exercise the DKG intake's
            // handling of a peer-supplied invalid contribution share.
            logger.Batch("sending invalid (zero) share to %s", m->dmn->proTxHash.ToString());
            skContrib = CBLSSecretKey{};
        }

        if (!qc.contributions->Encrypt(i, m->dmn->pdmnState->pubKeyOperator.Get(), skContrib)) {
            logger.Batch("failed to encrypt contribution for %s", m->dmn->proTxHash.ToString());
            return std::nullopt;
        }
    }

    logger.Batch("encrypted contributions. time=%d", t1.count());

    qc.sig = m_mn_activeman.Sign(qc.GetSignHash());

    logger.Flush();

    dkgDebugManager.UpdateLocalSessionStatus(params.type, quorumIndex, [&](CDKGDebugSessionStatus& status) {
        status.statusBits.sentContributions = true;
        return true;
    });

    return qc;
}

// Verifies all pending secret key contributions in one batch
// This is done by aggregating randomly weighted verification vectors belonging to the secret key contributions
// The resulting aggregated vvec is then used to recover a public key share
// The public key share must match the equally weighted public keys of the secret key contributions
// See CBLSWorker::VerifyContributionShares for more details.
void ActiveDKGSession::VerifyPendingContributions()
{
    AssertLockHeld(cs_pending);

    CDKGLogger logger(*this, __func__, __LINE__);

    cxxtimer::Timer t1(true);

    if (pendingContributionVerifications.empty()) {
        return;
    }

    std::vector<size_t> memberIndexes;
    std::vector<BLSVerificationVectorPtr> vvecs;
    std::vector<CBLSSecretKey> skContributions;

    for (const auto& idx : pendingContributionVerifications) {
        const auto& m = members[idx];
        if (m->bad || m->weComplain) {
            continue;
        }
        memberIndexes.emplace_back(idx);
        vvecs.emplace_back(receivedVvecs[idx]);
        skContributions.emplace_back(receivedSkContributions[idx]);
        // Write here to definitely store one contribution for each member no matter if
        // our share is valid or not, could be that others are still correct
        dkgManager.WriteEncryptedContributions(params.type, m_quorum_base_block_index, m->dmn->proTxHash, *vecEncryptedContributions[idx]);
    }

    // Defence in depth: every pending member may have been marked bad (e.g. a
    // double contribution) after it was enqueued, which the pre-filter check
    // above cannot catch. AsyncVerifyContributionShares guards empty input too,
    // but keep the call site correct on its own terms - this path terminated the
    // node before that guard existed.
    if (memberIndexes.empty()) {
        logger.Batch("all %d pending contributions were from bad or complained-about members, nothing to verify", pendingContributionVerifications.size());
        pendingContributionVerifications.clear();
        return;
    }

    auto result = blsWorker.VerifyContributionShares(myId, vvecs, skContributions, /*parallel=*/true,
                                                     /*aggregated=*/true);
    if (result.size() != memberIndexes.size()) {
        logger.Batch("VerifyContributionShares returned result of size %d but size %d was expected, something is wrong", result.size(), memberIndexes.size());
        return;
    }

    for (const auto i : util::irange(memberIndexes.size())) {
        if (!result[i]) {
            const auto& m = members[memberIndexes[i]];
            logger.Batch("invalid contribution from %s. will complain later", m->dmn->proTxHash.ToString());
            m->weComplain = true;
            dkgDebugManager.UpdateLocalMemberStatus(params.type, quorumIndex, m->idx, [&](CDKGDebugMemberStatus& status) {
                status.statusBits.weComplain = true;
                return true;
            });
        } else {
            size_t memberIdx = memberIndexes[i];
            dkgManager.WriteVerifiedSkContribution(params.type, m_quorum_base_block_index, members[memberIdx]->dmn->proTxHash, skContributions[i]);
        }
    }

    logger.Batch("verified %d pending contributions. time=%d", pendingContributionVerifications.size(), t1.count());
    pendingContributionVerifications.clear();
}

std::optional<CDKGComplaint> ActiveDKGSession::VerifyAndComplain(CConnman& connman)
{
    if (!AreWeMember()) {
        return std::nullopt;
    }

    {
        LOCK(cs_pending);
        VerifyPendingContributions();
    }

    CDKGLogger logger(*this, __func__, __LINE__);

    // we check all members if they sent us their contributions
    // we consider members as bad if they missed to send anything or if they sent multiple
    // in both cases we won't give them a second chance as they might be either down, buggy or an adversary
    // we assume that such a participant will be marked as bad by the whole network in most cases,
    // as propagation will ensure that all nodes see the same vvecs/contributions. In case nodes come to
    // different conclusions, the aggregation phase will handle this (most voted quorum key wins).

    cxxtimer::Timer t1(true);

    for (const auto& m : members) {
        if (m->bad) {
            continue;
        }
        if (m->contributions.empty()) {
            logger.Batch("%s did not send any contribution", m->dmn->proTxHash.ToString());
            MarkBadMember(m->idx);
            continue;
        }
    }

    logger.Batch("verified contributions. time=%d", t1.count());
    logger.Flush();

    VerifyConnectionAndMinProtoVersions(connman);

    return SendComplaint();
}

void ActiveDKGSession::VerifyConnectionAndMinProtoVersions(CConnman& connman) const
{
    assert(m_mn_metaman.IsValid());

    if (!IsQuorumPoseEnabled(params.type, m_sporkman)) {
        return;
    }

    CDKGLogger logger(*this, __func__, __LINE__);

    struct PeerInfo {
        int version{0};
        // Only masternode connections are judged: block-relay-only connections always advertise
        // relay=0, and one connection that provides a service is enough.
        bool has_mn_connection{false};
        bool relays_txs{false};
        bool serves_compact_filters{false};
    };
    Uint256HashMap<PeerInfo> peerInfo;
    connman.ForEachNode([&](const CNode* pnode) {
        auto verifiedProRegTxHash = pnode->GetVerifiedProRegTxHash();
        if (verifiedProRegTxHash.IsNull()) {
            return;
        }
        auto [it, inserted] = peerInfo.try_emplace(verifiedProRegTxHash);
        if (inserted) it->second.version = pnode->nVersion;
        if (pnode->m_masternode_connection) {
            it->second.has_mn_connection = true;
            it->second.relays_txs |= pnode->m_version_relay_txs;
            it->second.serves_compact_filters |= (pnode->m_version_services & NODE_COMPACT_FILTERS) != 0;
        }
    });

    const int base_height{m_quorum_base_block_index->nHeight};
    const auto signing_records = m_qblockman.GetSigningRecords(
        m_quorum_base_block_index->GetAncestor(base_height - base_height % params.dkgInterval), SIGNING_HISTORY_WINDOW);
    if (!signing_records) {
        LogPrint(BCLog::LLMQ_DKG, "ActiveDKGSession::%s -- signing history unavailable, skipping signing-history check\n", __func__);
    }
    bool fShouldAllMembersBeConnected = IsAllMembersConnectedEnabled(params.type, m_sporkman);
    for (const auto& m : members) {
        if (m->dmn->proTxHash == myProTxHash) {
            continue;
        }
        if (auto it = peerInfo.find(m->dmn->proTxHash); it == peerInfo.end()) {
            m->badConnection = fShouldAllMembersBeConnected;
            if (m->badConnection) {
                logger.Batch("%s is not connected to us, badConnection=1", m->dmn->proTxHash.ToString());
            }
        } else if (it->second.version < MIN_MASTERNODE_PROTO_VERSION) {
            m->badConnection = true;
            logger.Batch("%s does not have min proto version %d (has %d)", m->dmn->proTxHash.ToString(),
                         MIN_MASTERNODE_PROTO_VERSION, it->second.version);
        } else if (it->second.has_mn_connection && !it->second.relays_txs) {
            // A masternode signs InstantSend locks only for transactions in its own mempool
            m->badConnection = true;
            logger.Batch("%s does not relay transactions", m->dmn->proTxHash.ToString());
        } else if (it->second.has_mn_connection && !it->second.serves_compact_filters) {
            m->badConnection = true;
            logger.Batch("%s does not serve compact block filters", m->dmn->proTxHash.ToString());
        }
        if (m_mn_metaman.OutboundFailedTooManyTimes(m->dmn->proTxHash)) {
            m->badConnection = true;
            logger.Batch("%s failed to connect to it too many times", m->dmn->proTxHash.ToString());
        }
        // A Platform ban is signed by a BLS quorum, so it keeps nobody out of a P-384 quorum
        if (!Consensus::IsLLMQTypeP384(params.type) && m_mn_metaman.IsPlatformBanned(m->dmn->proTxHash)) {
            m->badConnection = true;
            logger.Batch("%s is Platform PoSe banned", m->dmn->proTxHash.ToString());
        }
    }

    if (!signing_records) {
        return;
    }
    // Members of a rotated quorum keep the state they had when their quarter was built
    const auto mn_list = m_dmnman.GetListForBlock(m_quorum_base_block_index);
    std::vector<uint256> candidates;
    for (const auto& m : members) {
        if (!m->bad && !m->badConnection) {
            candidates.emplace_back(m->dmn->proTxHash);
        }
    }
    const auto history_votes = SelectSigningHistoryVotes(*signing_records, mn_list, candidates,
                                                         static_cast<size_t>(params.minSize));
    for (const auto& m : members) {
        if (m->dmn->proTxHash == myProTxHash) {
            continue;
        }
        if (const auto it = history_votes.find(m->dmn->proTxHash); it != history_votes.end()) {
            const auto [valid, signed_count] = it->second;
            m->badConnection = true;
            logger.Batch("%s signed only %d of the %d recent commitments it was a valid member of",
                         m->dmn->proTxHash.ToString(), signed_count, valid);
        }
    }
}

std::optional<CDKGComplaint> ActiveDKGSession::SendComplaint()
{
    CDKGLogger logger(*this, __func__, __LINE__);

    assert(AreWeMember());

    CDKGComplaint qc(params);
    qc.llmqType = params.type;
    qc.quorumHash = m_quorum_base_block_index->GetBlockHash();
    qc.proTxHash = myProTxHash;

    int badCount = 0;
    int complaintCount = 0;
    for (const auto i : util::irange(members.size())) {
        const auto& m = members[i];
        if (m->bad || m->badConnection) {
            qc.badMembers[i] = true;
            badCount++;
        }
        // A badConnection vote (bad connection, or now too little signing history) does not
        // cancel a complaint about an invalid share. If the bad votes stay below
        // dkgBadVotesThreshold the dealer remains a valid member, and only a complaint makes
        // it justify, which is what lets us build our secret share and sign the commitment.
        // Receivers count the two bitsets independently, so a member may appear in both.
        if (!m->bad && m->weComplain) {
            qc.complainForMembers[i] = true;
            complaintCount++;
        }
    }

    if (badCount == 0 && complaintCount == 0) {
        return std::nullopt;
    }

    logger.Batch("sending complaint. badCount=%d, complaintCount=%d", badCount, complaintCount);

    if (IsP384()) {
        qc.p384Sig = m_mn_activeman.SignP384(qc.GetSignHash());
    } else {
        qc.sig = m_mn_activeman.Sign(qc.GetSignHash());
    }

    logger.Flush();

    dkgDebugManager.UpdateLocalSessionStatus(params.type, quorumIndex, [&](CDKGDebugSessionStatus& status) {
        status.statusBits.sentComplaint = true;
        return true;
    });

    return qc;
}

std::optional<CDKGJustification> ActiveDKGSession::VerifyAndJustify()
{
    if (!AreWeMember()) {
        return std::nullopt;
    }

    CDKGLogger logger(*this, __func__, __LINE__);

    Uint256HashSet justifyFor;

    for (const auto& m : members) {
        if (m->bad) {
            continue;
        }
        if (m->badMemberVotes.size() >= static_cast<size_t>(params.dkgBadVotesThreshold)) {
            logger.Batch("%s marked as bad as %d other members voted for this", m->dmn->proTxHash.ToString(), m->badMemberVotes.size());
            MarkBadMember(m->idx);
            continue;
        }
        if (m->complaints.empty()) {
            continue;
        }
        if (m->complaints.size() != 1) {
            logger.Batch("%s sent multiple complaints", m->dmn->proTxHash.ToString());
            MarkBadMember(m->idx);
            continue;
        }

        LOCK(invCs);
        if (const auto& qc = complaints.at(*m->complaints.begin());
                qc.complainForMembers[*myIdx]) {
            justifyFor.emplace(qc.proTxHash);
        }
    }

    logger.Flush();
    if (justifyFor.empty()) {
        return std::nullopt;
    }
    return SendJustification(justifyFor);
}

std::optional<CDKGJustification> ActiveDKGSession::SendJustification(const Uint256HashSet& forMembers)
{
    CDKGLogger logger(*this, __func__, __LINE__);

    assert(AreWeMember());

    logger.Batch("sending justification for %d members", forMembers.size());

    if (IsP384()) {
        logger.Flush();
        return SendP384Justification(forMembers);
    }

    CDKGJustification qj;
    qj.llmqType = params.type;
    qj.quorumHash = m_quorum_base_block_index->GetBlockHash();
    qj.proTxHash = myProTxHash;
    qj.contributions.reserve(forMembers.size());

    for (const uint32_t i : util::irange(members.size())) {
        const auto& m = members[i];
        if (forMembers.count(m->dmn->proTxHash) == 0) {
            continue;
        }
        logger.Batch("justifying for %s", m->dmn->proTxHash.ToString());

        CBLSSecretKey skContribution = m_sk_contributions[i];

        if (i != myIdx && ShouldSimulateError(DKGError::type::JUSTIFY_LIE)) {
            logger.Batch("lying for %s", m->dmn->proTxHash.ToString());
            skContribution.MakeNewKey();
        }

        qj.contributions.emplace_back(CDKGJustification::Contribution{i, skContribution});
    }

    if (ShouldSimulateError(DKGError::type::JUSTIFY_OMIT)) {
        logger.Batch("omitting");
        return std::nullopt;
    }

    qj.sig = m_mn_activeman.Sign(qj.GetSignHash());

    logger.Flush();

    dkgDebugManager.UpdateLocalSessionStatus(params.type, quorumIndex, [&](CDKGDebugSessionStatus& status) {
        status.statusBits.sentJustification = true;
        return true;
    });

    return qj;
}

std::optional<CDKGPrematureCommitment> ActiveDKGSession::VerifyAndCommit()
{
    if (!AreWeMember()) {
        return std::nullopt;
    }

    CDKGLogger logger(*this, __func__, __LINE__);

    std::vector<size_t> badMembers;
    badMembers.reserve(members.size());
    std::vector<size_t> openComplaintMembers;
    openComplaintMembers.reserve(members.size());

    for (const auto& m : members) {
        if (m->bad) {
            badMembers.emplace_back(m->idx);
            continue;
        }
        if (!m->complaintsFromOthers.empty()) {
            MarkBadMember(m->idx);
            openComplaintMembers.emplace_back(m->idx);
        }
    }

    // A member can copy another member's whole contribution: every share verifies, but the duplicated
    // coefficients make the quorum verification vector impossible to build, so no commitment could be made.
    // The copy can't be told from the original, so drop both; members that agree on the remaining members
    // and hold the same contributions drop the same ones and still agree on the commitment.
    std::vector<size_t> remainingMembers;
    std::vector<BLSVerificationVectorPtr> remainingVvecs;
    for (const auto& m : members) {
        if (!m->bad) {
            remainingMembers.emplace_back(m->idx);
            remainingVvecs.emplace_back(receivedVvecs[m->idx]);
        }
    }
    std::vector<size_t> sharedCoefficientMembers;
    // A P-384 contribution cannot be copied: its constant term signs for the dealer.
    if (!IsP384()) {
        for (const auto i : CBLSWorker::FindVerificationVectorsWithSharedCoefficients(remainingVvecs)) {
            MarkBadMember(remainingMembers[i]);
            sharedCoefficientMembers.emplace_back(remainingMembers[i]);
        }
    }

    if (!badMembers.empty() || !openComplaintMembers.empty() || !sharedCoefficientMembers.empty()) {
        logger.Batch("verification result:");
    }
    if (!badMembers.empty()) {
        logger.Batch("  members previously determined as bad:");
        for (const auto& idx : badMembers) {
            logger.Batch("    %s", members[idx]->dmn->proTxHash.ToString());
        }
    }
    if (!openComplaintMembers.empty()) {
        logger.Batch("  members with open complaints and now marked as bad:");
        for (const auto& idx : openComplaintMembers) {
            logger.Batch("    %s", members[idx]->dmn->proTxHash.ToString());
        }
    }
    if (!sharedCoefficientMembers.empty()) {
        logger.Batch("  members sharing verification vector coefficients and now marked as bad:");
        for (const auto& idx : sharedCoefficientMembers) {
            logger.Batch("    %s", members[idx]->dmn->proTxHash.ToString());
        }
    }

    logger.Flush();

    return SendCommitment();
}

std::optional<CDKGPrematureCommitment> ActiveDKGSession::SendCommitment()
{
    CDKGLogger logger(*this, __func__, __LINE__);

    assert(AreWeMember());

    logger.Batch("sending commitment");

    if (IsP384()) {
        logger.Flush();
        return SendP384Commitment();
    }

    CDKGPrematureCommitment qc(params);
    qc.llmqType = params.type;
    qc.quorumHash = m_quorum_base_block_index->GetBlockHash();
    qc.proTxHash = myProTxHash;

    for (const auto i : util::irange(members.size())) {
        const auto& m = members[i];
        if (!m->bad) {
            qc.validMembers[i] = true;
        }
    }

    if (qc.CountValidMembers() < params.minSize) {
        logger.Batch("not enough valid members. not sending commitment");
        return std::nullopt;
    }

    if (ShouldSimulateError(DKGError::type::COMMIT_OMIT) || ShouldSimulateError(DKGError::type::COMMIT_OMIT_ALL_TYPES)) {
        logger.Batch("omitting");
        return std::nullopt;
    }

    cxxtimer::Timer timerTotal(true);

    cxxtimer::Timer t1(true);
    std::vector<uint16_t> memberIndexes;
    std::vector<BLSVerificationVectorPtr> vvecs;
    std::vector<CBLSSecretKey> skContributions;
    if (!dkgManager.GetVerifiedContributions(params.type, m_quorum_base_block_index, qc.validMembers, memberIndexes, vvecs, skContributions)) {
        logger.Batch("failed to get valid contributions");
        return std::nullopt;
    }

    BLSVerificationVectorPtr vvec = cache.BuildQuorumVerificationVector(::SerializeHash(memberIndexes), vvecs);
    if (vvec == nullptr) {
        logger.Batch("failed to build quorum verification vector");
        return std::nullopt;
    }
    t1.stop();

    cxxtimer::Timer t2(true);
    CBLSSecretKey skShare = cache.AggregateSecretKeys(::SerializeHash(memberIndexes), skContributions);
    if (!skShare.IsValid()) {
        logger.Batch("failed to build own secret share");
        return std::nullopt;
    }
    t2.stop();

    logger.Batch("pubKeyShare=%s", skShare.GetPublicKey().ToString());

    cxxtimer::Timer t3(true);
    qc.quorumPublicKey = (*vvec)[0];
    qc.quorumVvecHash = ::SerializeHash(*vvec);

    int lieType = -1;
    if (ShouldSimulateError(DKGError::type::COMMIT_LIE)) {
        lieType = GetRand<int>(/*nMax=*/5);
        logger.Batch("lying on commitment. lieType=%d", lieType);
    }

    if (lieType == 0) {
        CBLSSecretKey k;
        k.MakeNewKey();
        qc.quorumPublicKey = k.GetPublicKey();
    } else if (lieType == 1) {
        (*qc.quorumVvecHash.begin())++;
    }

    uint256 commitmentHash = BuildCommitmentHash(qc.llmqType, qc.quorumHash, qc.validMembers, qc.quorumPublicKey,
                                                 qc.quorumVvecHash, BLSScheme::Basic);

    if (lieType == 2) {
        (*commitmentHash.begin())++;
    }

    qc.sig = m_mn_activeman.Sign(commitmentHash);
    qc.quorumSig = skShare.Sign(commitmentHash);

    if (lieType == 3) {
        auto buf = qc.sig.ToBytes();
        buf[5]++;
        qc.sig.SetBytes(buf);
    } else if (lieType == 4) {
        auto buf = qc.quorumSig.ToBytes();
        buf[5]++;
        qc.quorumSig.SetBytes(buf);
    }

    t3.stop();
    timerTotal.stop();

    logger.Batch("built premature commitment. time1=%d, time2=%d, time3=%d, totalTime=%d",
                    t1.count(), t2.count(), t3.count(), timerTotal.count());


    logger.Flush();

    dkgDebugManager.UpdateLocalSessionStatus(params.type, quorumIndex, [&](CDKGDebugSessionStatus& status) {
        status.statusBits.sentPrematureCommitment = true;
        return true;
    });

    return qc;
}

std::vector<CFinalCommitment> ActiveDKGSession::FinalizeCommitments()
{
    if (!AreWeMember()) {
        return {};
    }

    if (IsP384()) {
        return FinalizeP384Commitments();
    }

    CDKGLogger logger(*this, __func__, __LINE__);

    using Key = std::vector<bool>;
    std::map<Key, std::vector<CDKGPrematureCommitment>> commitmentsMap;

    {
        LOCK(invCs);

        for (const auto& p : prematureCommitments) {
            const auto& qc = p.second;
            if (validCommitments.count(p.first) == 0) {
                continue;
            }

            // should have been verified before
            assert(qc.CountValidMembers() >= params.minSize);

            auto it = commitmentsMap.find(qc.validMembers);
            if (it == commitmentsMap.end()) {
                it = commitmentsMap.emplace(qc.validMembers, std::vector<CDKGPrematureCommitment>()).first;
            }

            it->second.emplace_back(qc);
        }
    }

    std::vector<CFinalCommitment> finalCommitments;
    for (const auto& p : commitmentsMap) {
        const auto& cvec = p.second;
        if (cvec.size() < static_cast<size_t>(params.minSize)) {
            // commitment was signed by a minority
            continue;
        }

        std::vector<CBLSId> signerIds;
        std::vector<CBLSSignature> thresholdSigs;

        const auto& first = cvec[0];

        CFinalCommitment fqc(params, first.quorumHash);
        fqc.validMembers = first.validMembers;
        fqc.quorumPublicKey = first.quorumPublicKey;
        fqc.quorumVvecHash = first.quorumVvecHash;

        const bool isQuorumRotationEnabled{IsQuorumRotationEnabled(params, m_quorum_base_block_index)};
        // TODO: always put `true` here: so far as v19 is activated, we always write BASIC now
        fqc.nVersion = CFinalCommitment::GetVersion(isQuorumRotationEnabled, DeploymentActiveAfter(m_quorum_base_block_index, m_chainman.GetConsensus(), Consensus::DEPLOYMENT_V19));
        fqc.quorumIndex = isQuorumRotationEnabled ? quorumIndex : 0;

        uint256 commitmentHash = BuildCommitmentHash(fqc.llmqType, fqc.quorumHash, fqc.validMembers,
                                                     fqc.quorumPublicKey, fqc.quorumVvecHash, BLSScheme::Basic);

        std::vector<CBLSSignature> aggSigs;
        std::vector<CBLSPublicKey> aggPks;
        aggSigs.reserve(cvec.size());
        aggPks.reserve(cvec.size());

        for (const auto& qc : cvec) {
            if (qc.quorumPublicKey != first.quorumPublicKey || qc.quorumVvecHash != first.quorumVvecHash) {
                logger.Batch("quorumPublicKey or quorumVvecHash does not match, skipping");
                continue;
            }

            size_t signerIndex = membersMap[qc.proTxHash];
            const auto& m = members[signerIndex];

            fqc.signers[signerIndex] = true;
            aggSigs.emplace_back(qc.sig);
            aggPks.emplace_back(m->dmn->pdmnState->pubKeyOperator.Get());

            signerIds.emplace_back(m->id);
            thresholdSigs.emplace_back(qc.quorumSig);
        }

        cxxtimer::Timer t1(true);
        fqc.membersSig = CBLSSignature::AggregateSecure(aggSigs, aggPks, commitmentHash);
        t1.stop();

        cxxtimer::Timer t2(true);
        if (!fqc.quorumSig.Recover(thresholdSigs, signerIds)) {
            logger.Batch("failed to recover quorum sig");
            continue;
        }
        t2.stop();

        cxxtimer::Timer t3(true);
        if (!fqc.Verify({m_dmnman, m_qsnapman, m_chainman, m_quorum_base_block_index}, BLSScheme::Basic)) {
            logger.Batch("failed to verify final commitment");
            continue;
        }
        t3.stop();

        finalCommitments.emplace_back(fqc);

        logger.Batch("final commitment: validMembers=%d, signers=%d, quorumPublicKey=%s, time1=%d, time2=%d, time3=%d",
                        fqc.CountValidMembers(), fqc.CountSigners(), fqc.quorumPublicKey.ToString(),
                        t1.count(), t2.count(), t3.count());
    }

    logger.Flush();

    return finalCommitments;
}

CFinalCommitment ActiveDKGSession::FinalizeSingleCommitment()
{
    if (!AreWeMember()) {
        return {};
    }

    CDKGLogger logger(*this, __func__, __LINE__);

    CFinalCommitment fqc(params, m_quorum_base_block_index->GetBlockHash());


    fqc.signers = {true};
    fqc.validMembers = {true};

    CBLSSecretKey sk1;
    sk1.MakeNewKey();

    fqc.quorumPublicKey = sk1.GetPublicKey();
    fqc.quorumVvecHash = {};

    // use just MN's operator public key as quorum pubkey.
    // TODO: use sk1 here instead and use recovery mechanism from shares, but that's not trivial to do
    const bool workaround_qpublic_key = true;
    if (workaround_qpublic_key) {
        fqc.quorumPublicKey = m_mn_activeman.GetPubKey();
    }
    const bool isQuorumRotationEnabled{false};
    fqc.nVersion = CFinalCommitment::GetVersion(isQuorumRotationEnabled,
                                                DeploymentActiveAfter(m_quorum_base_block_index, m_chainman.GetConsensus(),
                                                                      Consensus::DEPLOYMENT_V19));
    fqc.quorumIndex = 0;

    uint256 commitmentHash = BuildCommitmentHash(fqc.llmqType, fqc.quorumHash, fqc.validMembers, fqc.quorumPublicKey,
                                                 fqc.quorumVvecHash, BLSScheme::Basic);
    fqc.quorumSig = sk1.Sign(commitmentHash);

    fqc.membersSig = m_mn_activeman.Sign(commitmentHash);

    if (workaround_qpublic_key) {
        fqc.quorumSig = fqc.membersSig;
    }

    if (!fqc.Verify({m_dmnman, m_qsnapman, m_chainman, m_quorum_base_block_index}, BLSScheme::Basic)) {
        logger.Batch("failed to verify final commitment");
        assert(false);
    }

    logger.Batch("final commitment: validMembers=%d, signers=%d, quorumPublicKey=%s", fqc.CountValidMembers(),
                 fqc.CountSigners(), fqc.quorumPublicKey.ToString());

    logger.Flush();

    return fqc;
}

bool ActiveDKGSession::MaybeDecrypt(const CBLSIESMultiRecipientObjects<CBLSSecretKey>& obj, size_t idx,
                                    CBLSSecretKey& ret_obj)
{
    return m_mn_activeman.Decrypt(obj, idx, ret_obj);
}

std::optional<p384::Scalar> ActiveDKGSession::MaybeDecryptP384(const tvrf::EncryptedShares& shares, size_t idx,
                                                               const uint256& context)
{
    return m_mn_activeman.DecryptP384Share(shares, idx, context);
}

bool ActiveDKGSession::HaveRegisteredP384Key() const
{
    if (!myIdx) return false;
    const auto& registered{members[*myIdx]->dmn->pdmnState->pubKeyOperatorP384};
    return !registered.IsNull() && registered == m_mn_activeman.GetP384PubKey();
}

std::optional<CDKGContribution> ActiveDKGSession::SendP384Contributions()
{
    CDKGLogger logger(*this, __func__, __LINE__);

    CDKGContribution qc;
    qc.llmqType = params.type;
    qc.quorumHash = m_quorum_base_block_index->GetBlockHash();
    qc.proTxHash = myProTxHash;
    qc.p384Vvec = std::make_shared<const std::vector<p384::Point>>(m_p384_dealing.vvec);
    qc.p384Pop = tvrf::SignEcdsa(m_p384_dealing.secret,
                                 CDKGContribution::GetP384PopHash(qc.llmqType, qc.quorumHash, qc.proTxHash,
                                                                  tvrf::HashVerificationVector(m_p384_dealing.vvec)));

    cxxtimer::Timer t1(true);
    std::vector<std::optional<p384::Point>> recipients;
    std::vector<p384::Scalar> shares;
    recipients.reserve(members.size());
    shares.reserve(members.size());
    for (const auto i : util::irange(members.size())) {
        const auto& m = members[i];
        // A member without a registered key gets no share: it cannot take part in this DKG.
        recipients.push_back(m->dmn->pdmnState->pubKeyOperatorP384.Get());
        p384::Scalar share{m_p384_dealing.shares[i]};

        if (i != myIdx && ShouldSimulateError(DKGError::type::CONTRIBUTION_LIE)) {
            logger.Batch("lying for %s", m->dmn->proTxHash.ToString());
            share = tvrf::RandomScalar();
        }
        if (i != myIdx && ShouldSimulateError(DKGError::type::CONTRIBUTION_INVALID)) {
            logger.Batch("sending invalid (zero) share to %s", m->dmn->proTxHash.ToString());
            share = p384::Scalar{};
        }
        shares.push_back(share);
    }
    qc.p384Shares = std::make_shared<const tvrf::EncryptedShares>(
        tvrf::EncryptShares(recipients, shares, CDKGContribution::GetP384ShareContext(qc.llmqType, qc.quorumHash, qc.proTxHash)));

    logger.Batch("encrypted contributions. time=%d", t1.count());

    qc.p384Sig = m_mn_activeman.SignP384(qc.GetSignHash());

    logger.Flush();

    dkgDebugManager.UpdateLocalSessionStatus(params.type, quorumIndex, [&](CDKGDebugSessionStatus& status) {
        status.statusBits.sentContributions = true;
        return true;
    });

    return qc;
}

std::optional<CDKGJustification> ActiveDKGSession::SendP384Justification(const Uint256HashSet& forMembers)
{
    CDKGLogger logger(*this, __func__, __LINE__);

    if (m_p384_dealing.shares.size() != members.size()) {
        logger.Batch("we did not contribute, nothing to justify");
        return std::nullopt;
    }

    CDKGJustification qj;
    qj.llmqType = params.type;
    qj.quorumHash = m_quorum_base_block_index->GetBlockHash();
    qj.proTxHash = myProTxHash;
    qj.p384Contributions.reserve(forMembers.size());

    for (const uint32_t i : util::irange(members.size())) {
        const auto& m = members[i];
        if (forMembers.count(m->dmn->proTxHash) == 0) {
            continue;
        }
        logger.Batch("justifying for %s", m->dmn->proTxHash.ToString());

        p384::Scalar share{m_p384_dealing.shares[i]};
        if (i != myIdx && ShouldSimulateError(DKGError::type::JUSTIFY_LIE)) {
            logger.Batch("lying for %s", m->dmn->proTxHash.ToString());
            share = tvrf::RandomScalar();
        }
        qj.p384Contributions.emplace_back(CDKGJustification::P384Contribution{i, share});
    }

    if (ShouldSimulateError(DKGError::type::JUSTIFY_OMIT)) {
        logger.Batch("omitting");
        return std::nullopt;
    }

    qj.p384Sig = m_mn_activeman.SignP384(qj.GetSignHash());

    logger.Flush();

    dkgDebugManager.UpdateLocalSessionStatus(params.type, quorumIndex, [&](CDKGDebugSessionStatus& status) {
        status.statusBits.sentJustification = true;
        return true;
    });

    return qj;
}

std::optional<CDKGPrematureCommitment> ActiveDKGSession::SendP384Commitment()
{
    CDKGLogger logger(*this, __func__, __LINE__);

    CDKGPrematureCommitment qc(params);
    qc.llmqType = params.type;
    qc.quorumHash = m_quorum_base_block_index->GetBlockHash();
    qc.proTxHash = myProTxHash;

    for (const auto i : util::irange(members.size())) {
        if (!members[i]->bad) {
            qc.validMembers[i] = true;
        }
    }

    if (qc.CountValidMembers() < params.minSize) {
        logger.Batch("not enough valid members. not sending commitment");
        return std::nullopt;
    }

    if (ShouldSimulateError(DKGError::type::COMMIT_OMIT) || ShouldSimulateError(DKGError::type::COMMIT_OMIT_ALL_TYPES)) {
        logger.Batch("omitting");
        return std::nullopt;
    }

    cxxtimer::Timer timerTotal(true);

    const auto quorum_key{GetP384QuorumKey(qc.validMembers)};
    if (quorum_key == nullptr) {
        logger.Batch("failed to build quorum verification vector");
        return std::nullopt;
    }

    // Our key share is the sum of our shares of the valid members' contributions.
    p384::Scalar sk_share;
    for (const auto i : util::irange(members.size())) {
        if (!qc.validMembers[i]) continue;
        if (!m_p384_shares[i]) {
            logger.Batch("failed to build own secret share: no share from %s", members[i]->dmn->proTxHash.ToString());
            return std::nullopt;
        }
        sk_share = sk_share + *m_p384_shares[i];
    }
    const p384::Point pk_share{P384PublicShare(*quorum_key, *myIdx)};
    if (!(p384::Point::MulGen(sk_share) == pk_share)) {
        logger.Batch("failed to build own secret share: it does not match the quorum verification vector");
        return std::nullopt;
    }

    logger.Batch("pubKeyShare=%s", pk_share.ToString());

    qc.p384QuorumPublicKey = quorum_key->PublicKey();
    qc.quorumVvecHash = tvrf::HashVerificationVector(quorum_key->VerificationVector());

    int lieType = -1;
    if (ShouldSimulateError(DKGError::type::COMMIT_LIE)) {
        lieType = GetRand<int>(/*nMax=*/5);
        logger.Batch("lying on commitment. lieType=%d", lieType);
    }

    if (lieType == 0) {
        qc.p384QuorumPublicKey = p384::Point::MulGen(tvrf::RandomScalar());
    } else if (lieType == 1) {
        (*qc.quorumVvecHash.begin())++;
    }

    uint256 commitmentHash = qc.GetSignHash();

    if (lieType == 2) {
        (*commitmentHash.begin())++;
    }

    qc.p384Sig = m_mn_activeman.SignP384(commitmentHash);
    qc.p384QuorumSig = tvrf::Evaluate(sk_share, pk_share, tvrf::MessageContext{commitmentHash});

    if (lieType == 3) {
        qc.p384Sig.bytes[5]++;
    } else if (lieType == 4) {
        qc.p384QuorumSig.c[5]++;
    }

    timerTotal.stop();
    logger.Batch("built premature commitment. totalTime=%d", timerTotal.count());
    logger.Flush();

    dkgDebugManager.UpdateLocalSessionStatus(params.type, quorumIndex, [&](CDKGDebugSessionStatus& status) {
        status.statusBits.sentPrematureCommitment = true;
        return true;
    });

    return qc;
}

std::vector<CFinalCommitment> ActiveDKGSession::FinalizeP384Commitments()
{
    CDKGLogger logger(*this, __func__, __LINE__);

    using Key = std::vector<bool>;
    std::map<Key, std::vector<CDKGPrematureCommitment>> commitmentsMap;

    {
        LOCK(invCs);

        for (const auto& [hash, qc] : prematureCommitments) {
            if (validCommitments.count(hash) == 0) {
                continue;
            }

            // should have been verified before
            assert(qc.CountValidMembers() >= params.minSize);

            commitmentsMap[qc.validMembers].emplace_back(qc);
        }
    }

    std::vector<CFinalCommitment> finalCommitments;
    for (const auto& [valid_members, cvec] : commitmentsMap) {
        if (cvec.size() < static_cast<size_t>(params.minSize)) {
            // commitment was signed by a minority
            continue;
        }

        const auto quorum_key{GetP384QuorumKey(valid_members)};
        if (quorum_key == nullptr) {
            logger.Batch("failed to build quorum verification vector, skipping");
            continue;
        }

        const bool isQuorumRotationEnabled{IsQuorumRotationEnabled(params, m_quorum_base_block_index)};
        CFinalCommitment fqc(params, m_quorum_base_block_index->GetBlockHash());
        fqc.nVersion = CFinalCommitment::GetVersion(params.type, isQuorumRotationEnabled, /*is_basic_scheme_active=*/true);
        fqc.quorumIndex = isQuorumRotationEnabled ? quorumIndex : 0;
        fqc.validMembers = valid_members;
        fqc.p384Vvec = tvrf::LazyPoints{quorum_key->VerificationVector()};
        fqc.quorumVvecHash = fqc.p384Vvec.Hash();

        // One signature per signer in member order. The certificate takes the first threshold of
        // the signers that the commitment calls valid.
        std::map<size_t, const CDKGPrematureCommitment*> by_signer;
        for (const auto& qc : cvec) {
            if (!(qc.p384QuorumPublicKey == quorum_key->PublicKey()) || qc.quorumVvecHash != fqc.quorumVvecHash) {
                logger.Batch("quorumPublicKey or quorumVvecHash does not match, skipping");
                continue;
            }
            // A commitment that arrived before all contributions was relayed without this check
            const size_t signer_index{membersMap[qc.proTxHash]};
            if (!tvrf::VerifyPartial(P384PublicShare(*quorum_key, signer_index), tvrf::MessageContext{qc.GetSignHash()}, qc.p384QuorumSig)) {
                logger.Batch("invalid quorumSig from %s, skipping", qc.proTxHash.ToString());
                continue;
            }
            by_signer.emplace(signer_index, &qc);
        }
        if (by_signer.size() < static_cast<size_t>(params.minSize)) {
            continue;
        }

        // A member that the others excluded still holds a share of the quorum key and signs the
        // commitment that excludes it. It stays a signer, as with BLS, but Verify() refuses a
        // certificate that uses its evaluation.
        std::vector<std::pair<uint16_t, tvrf::PartialEval>> evals;
        for (const auto& [signer_index, qc] : by_signer) {
            fqc.signers[signer_index] = true;
            fqc.p384MembersSigs.push_back(qc->p384Sig);
            if (valid_members[signer_index]) {
                evals.emplace_back(static_cast<uint16_t>(signer_index), qc->p384QuorumSig);
            }
        }
        auto cert{tvrf::BuildCertificate(static_cast<size_t>(params.size), static_cast<size_t>(params.threshold), evals)};
        if (!cert) {
            logger.Batch("%d of %d signers are valid members, too few for the quorum certificate", evals.size(), by_signer.size());
            continue;
        }
        fqc.p384QuorumCert = tvrf::LazyCertificate{*cert};

        cxxtimer::Timer t1(true);
        if (!fqc.Verify({m_dmnman, m_qsnapman, m_chainman, m_quorum_base_block_index}, BLSScheme::Basic)) {
            logger.Batch("failed to verify final commitment");
            continue;
        }
        t1.stop();

        logger.Batch("final commitment: validMembers=%d, signers=%d, quorumPublicKey=%s, verifyTime=%d",
                     fqc.CountValidMembers(), fqc.CountSigners(), fqc.QuorumPublicKeyString(), t1.count());

        finalCommitments.emplace_back(std::move(fqc));
    }

    logger.Flush();

    return finalCommitments;
}
} // namespace llmq

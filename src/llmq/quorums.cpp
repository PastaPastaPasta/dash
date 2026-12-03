// Copyright (c) 2018-2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/quorums.h>

#include <evo/deterministicmns.h>
#include <llmq/commitment.h>
#include <llmq/p384_cert.h>
#include <util/helpers.h>

#include <dbwrapper.h>

#include <memory>
#include <ranges>

namespace llmq {
const std::string DB_QUORUM_SK_SHARE = "q_Qsk";
const std::string DB_QUORUM_QUORUM_VVEC = "q_Qqvvec";

uint256 MakeQuorumKey(const CQuorum& q)
{
    HashWriter hw{};
    hw << q.params.type;
    hw << q.qc->quorumHash;
    for (const auto& dmn : q.members) {
        hw << dmn->proTxHash;
    }
    return hw.GetHash();
}

void DataCleanupHelper(CDBWrapper& db, const Uint256HashSet& skip_list, bool compact)
{
    const auto prefixes = {DB_QUORUM_QUORUM_VVEC, DB_QUORUM_SK_SHARE};

    CDBBatch batch(db);
    std::unique_ptr<CDBIterator> pcursor(db.NewIterator());

    for (const auto& prefix : prefixes) {
        auto start = std::make_tuple(prefix, uint256());
        pcursor->Seek(start);

        int count{0};
        while (pcursor->Valid()) {
            decltype(start) k;

            if (!pcursor->GetKey(k) || std::get<0>(k) != prefix) {
                break;
            }

            pcursor->Next();

            if (skip_list.find(std::get<1>(k)) != skip_list.end()) continue;

            ++count;
            batch.Erase(k);

            if (batch.SizeEstimate() >= (1 << 24)) {
                db.WriteBatch(batch);
                batch.Clear();
            }
        }

        db.WriteBatch(batch);

        LogPrint(BCLog::LLMQ, "CQuorumManager::%s -- %s removed %d\n", __func__, prefix, count);
    }

    pcursor.reset();

    if (compact) {
        // Avoid using this on regular cleanups, use on db migrations only
        LogPrint(BCLog::LLMQ, "CQuorumManager::%s -- compact start\n", __func__);
        db.CompactFull();
        LogPrint(BCLog::LLMQ, "CQuorumManager::%s -- compact end\n", __func__);
    }
}

std::string CQuorumDataRequest::GetErrorString() const
{
    switch (nError) {
        case (Errors::NONE):
            return "NONE";
        case (Errors::QUORUM_TYPE_INVALID):
            return "QUORUM_TYPE_INVALID";
        case (Errors::QUORUM_BLOCK_NOT_FOUND):
            return "QUORUM_BLOCK_NOT_FOUND";
        case (Errors::QUORUM_NOT_FOUND):
            return "QUORUM_NOT_FOUND";
        case (Errors::MASTERNODE_IS_NO_MEMBER):
            return "MASTERNODE_IS_NO_MEMBER";
        case (Errors::QUORUM_VERIFICATION_VECTOR_MISSING):
            return "QUORUM_VERIFICATION_VECTOR_MISSING";
        case (Errors::ENCRYPTED_CONTRIBUTIONS_MISSING):
            return "ENCRYPTED_CONTRIBUTIONS_MISSING";
        case (Errors::UNDEFINED):
            return "UNDEFINED";
        default:
            return "UNDEFINED";
    }
    return "UNDEFINED";
}

CQuorum::CQuorum(const Consensus::LLMQParams& _params, CBLSWorker& _blsWorker,
                 CFinalCommitmentPtr _qc, const CBlockIndex* _pQuorumBaseBlockIndex,
                 const uint256& _minedBlockHash, Span<CDeterministicMNCPtr> _members) :
    params{_params},
    qc{std::move(_qc)},
    m_quorum_base_block_index{_pQuorumBaseBlockIndex},
    minedBlockHash{_minedBlockHash},
    members{_members.begin(), _members.end()},
    blsCache{_blsWorker},
    m_p384_key{qc && qc->IsP384() && !qc->p384Vvec.empty() && static_cast<size_t>(params.size) <= tvrf::MAX_MEMBERS
                   ? SharedP384QuorumKey(qc->p384Vvec, static_cast<size_t>(params.size))
                   : nullptr}
{
    assert(qc != nullptr);
    assert(m_quorum_base_block_index != nullptr);
}

CQuorum::~CQuorum() = default;

bool CQuorum::SetVerificationVector(const std::vector<CBLSPublicKey>& quorumVecIn)
{
    const auto quorumVecInSerialized = ::SerializeHash(quorumVecIn);

    LOCK(cs_vvec_shShare);
    if (quorumVecInSerialized != qc->quorumVvecHash) {
        return false;
    }
    quorumVvec = std::make_shared<std::vector<CBLSPublicKey>>(quorumVecIn);
    return true;
}

bool CQuorum::SetSecretKeyShare(const CBLSSecretKey& secretKeyShare, const uint256& protx_hash)
{
    if (protx_hash.IsNull() || !secretKeyShare.IsValid() || (secretKeyShare.GetPublicKey() != GetPubKeyShare(GetMemberIndex(protx_hash)))) {
        return false;
    }
    LOCK(cs_vvec_shShare);
    skShare = secretKeyShare;
    return true;
}

bool CQuorum::IsMember(const uint256& proTxHash) const
{
    return std::ranges::any_of(members, [&proTxHash](const auto& dmn) { return dmn->proTxHash == proTxHash; });
}

bool CQuorum::IsValidMember(const uint256& proTxHash) const
{
    for (const auto i : util::irange(members.size())) {
        // cppcheck-suppress useStlAlgorithm
        if (members[i]->proTxHash == proTxHash) {
            return qc->validMembers[i];
        }
    }
    return false;
}

CBLSPublicKey CQuorum::GetPubKeyShare(size_t memberIdx) const
{
    LOCK(cs_vvec_shShare);
    if (!HasVerificationVectorInternal() || memberIdx >= members.size() || !qc->validMembers[memberIdx]) {
        return CBLSPublicKey();
    }
    const auto& m = members[memberIdx];
    return blsCache.BuildPubKeyShare(m->proTxHash, quorumVvec, CBLSId(m->proTxHash));
}

std::optional<p384::Point> CQuorum::GetP384PubKeyShare(size_t memberIdx) const
{
    if (m_p384_key == nullptr || memberIdx >= members.size() || !qc->validMembers[memberIdx]) {
        return std::nullopt;
    }
    return m_p384_key->PublicShare(memberIdx);
}

bool CQuorum::SetP384SecretKeyShare(const p384::Scalar& share, const uint256& protx_hash)
{
    const int member_index{protx_hash.IsNull() ? -1 : GetMemberIndex(protx_hash)};
    if (member_index < 0 || share.IsZero()) return false;
    const auto pub_share{GetP384PubKeyShare(static_cast<size_t>(member_index))};
    if (!pub_share || !(p384::Point::MulGen(share) == *pub_share)) {
        return false;
    }
    LOCK(cs_vvec_shShare);
    m_p384_sk_share = share;
    return true;
}

bool CQuorum::ReadP384SecretKeyShare(const CDBWrapper& db, const uint256& protx_hash)
{
    p384::Scalar share;
    if (m_p384_key == nullptr || !db.Read(std::make_pair(DB_QUORUM_SK_SHARE, MakeQuorumKey(*this)), share)) {
        return false;
    }
    // A share stored for another commitment of this quorum hash (a reorganisation mined one with
    // other valid members) does not match this one's public share and must not be signed with.
    return SetP384SecretKeyShare(share, protx_hash);
}

std::optional<p384::Scalar> CQuorum::GetP384SkShare() const
{
    LOCK(cs_vvec_shShare);
    return m_p384_sk_share;
}

bool CQuorum::VerifyP384(const uint256& sign_hash, const tvrf::Certificate& cert) const
{
    if (m_p384_key == nullptr) return false;
    // The threshold counts valid members. The vector gives a public share for every index of the
    // quorum type, also for a member the DKG excluded, whose share is refused when it is relayed.
    for (const uint16_t index : cert.SignerIndexes()) {
        if (index >= members.size() || !qc->validMembers[index]) return false;
    }
    return VerifyP384Certificate(*m_p384_key, sign_hash, cert);
}

bool CQuorum::HasSkShare() const
{
    LOCK(cs_vvec_shShare);
    return IsP384() ? m_p384_sk_share.has_value() : skShare.IsValid();
}

bool CQuorum::HasVerificationVector() const {
    LOCK(cs_vvec_shShare);
    return HasVerificationVectorInternal();
}

bool CQuorum::HasVerificationVectorInternal() const {
    AssertLockHeld(cs_vvec_shShare);
    // A P-384 quorum always has it: it is part of the commitment
    return IsP384() ? m_p384_key != nullptr : quorumVvec != nullptr;
}

CBLSSecretKey CQuorum::GetSkShare() const
{
    LOCK(cs_vvec_shShare);
    return skShare;
}

int CQuorum::GetMemberIndex(const uint256& proTxHash) const
{
    for (const auto i : util::irange(members.size())) {
        // cppcheck-suppress useStlAlgorithm
        if (members[i]->proTxHash == proTxHash) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

void CQuorum::WriteContributions(CDBWrapper& db) const
{
    uint256 dbKey = MakeQuorumKey(*this);

    LOCK(cs_vvec_shShare);
    if (IsP384()) {
        // The verification vector is in the commitment; only the secret share needs storing
        if (m_p384_sk_share) {
            db.Write(std::make_pair(DB_QUORUM_SK_SHARE, dbKey), *m_p384_sk_share);
        }
        return;
    }
    if (HasVerificationVectorInternal()) {
        DataStream s{};
        WriteCompactSize(s, quorumVvec->size());
        for (const auto& pubkey : *quorumVvec) {
            s << pubkey;
        }
        db.Write(std::make_pair(DB_QUORUM_QUORUM_VVEC, dbKey), Span{s});
    }
    if (skShare.IsValid()) {
        db.Write(std::make_pair(DB_QUORUM_SK_SHARE, dbKey), skShare);
    }
}

bool CQuorum::ReadContributions(const CDBWrapper& db)
{
    uint256 dbKey = MakeQuorumKey(*this);
    DataStream s{};

    if (IsP384()) {
        // Nothing to read: the public data of a P-384 quorum is its commitment, and a member's
        // secret share is read with ReadP384SecretKeyShare(), which checks it.
        return false;
    }

    if (!db.ReadDataStream(std::make_pair(DB_QUORUM_QUORUM_VVEC, dbKey), s)) {
        return false;
    }

    size_t vvec_size = ReadCompactSize(s);
    CBLSPublicKey pubkey;
    std::vector<CBLSPublicKey> qv;
    for ([[maybe_unused]] size_t _ : util::irange(vvec_size)) {
        s >> pubkey;
        qv.emplace_back(pubkey);
    }

    LOCK(cs_vvec_shShare);
    quorumVvec = std::make_shared<std::vector<CBLSPublicKey>>(std::move(qv));
    // We ignore the return value here as it is ok if this fails. If it fails, it usually means that we are not a
    // member of the quorum but observed the whole DKG process to have the quorum verification vector.
    db.Read(std::make_pair(DB_QUORUM_SK_SHARE, dbKey), skShare);

    return true;
}
} // namespace llmq

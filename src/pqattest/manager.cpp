// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/manager.h>

#include <bls/bls.h>
#include <chain.h>
#include <chainlock/chainlock.h>
#include <chainlock/handler.h>
#include <chainparams.h>
#include <dbwrapper.h>
#include <logging.h>
#include <protocol.h>
#include <validation.h>

#include <univalue.h>

#include <algorithm>

namespace pqattest {
namespace {

constexpr uint8_t DB_CERT{'c'};
constexpr uint8_t DB_BEST{'b'};
constexpr uint8_t DB_PRUNED_BELOW{'p'};

//! An attestation this far above the tip names a block we cannot have: dropped unprocessed
constexpr int MAX_HEIGHT_AHEAD{3};
//! Attestations and their sets are kept this many blocks below the tip or the best certificate
constexpr int KEEP_ATTESTATION_DEPTH{4};
//! Objects waiting for their block, across all peers
constexpr size_t MAX_PENDING{64};
//! Of which one peer may hold this many
constexpr int MAX_PENDING_PER_PEER{4};
//! Certificates kept in memory for getdata
constexpr int KEEP_CERTS_IN_MEMORY{8};

} // namespace

Manager::Manager(ChainstateManager& chainman, CDeterministicMNManager& dmnman, chainlock::Chainlocks& chainlocks,
                 const Options& options) :
    m_chainman{chainman},
    m_chainlocks{chainlocks},
    m_keep_certificates{options.keep_certificates},
    m_options{options},
    m_quorums{dmnman},
    m_chain_id{ChainId(chainman.GetConsensus())}
{
    if (options.wipe && !options.memory_only) {
        std::error_code ec;
        fs::remove_all(options.db_path, ec);
    }
}

CDBWrapper* Manager::OpenDb(bool create) const
{
    if (m_db) return m_db.get();
    // A node that has never stored a certificate has no database: with the deployment
    // inactive nothing is created in the data directory.
    if (!create && !m_options.memory_only && !fs::exists(m_options.db_path)) return nullptr;
    try {
        m_db = std::make_unique<CDBWrapper>(
            DBParams{.path = m_options.db_path, .cache_bytes = size_t{1} << 20, .memory_only = m_options.memory_only});
    } catch (const std::exception& e) {
        LogPrintf("pqattest::Manager::%s -- ERROR: cannot open %s: %s\n", __func__, fs::PathToString(m_options.db_path),
                  e.what());
        return nullptr;
    }
    return m_db.get();
}

Manager::~Manager() = default;

const CBlockIndex* Manager::LookupBlock(const uint256& hash) const
{
    return WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(hash));
}

Stages Manager::GetStages() const
{
    const CBlockIndex* const tip{WITH_LOCK(::cs_main, return m_chainman.ActiveChain().Tip())};
    return pqattest::GetStages(tip, m_chainman);
}

bool Manager::WorkBlockConnected(const Consensus::PQQuorumParams& params, const CBlockIndex* pindex, int height) const
{
    const int work_height{CycleHeight(params, height) - WORK_DEPTH};
    if (work_height < 0 || work_height > pindex->nHeight) return false;
    const CBlockIndex* const work_block{pindex->GetAncestor(work_height)};
    return work_block != nullptr && WITH_LOCK(::cs_main, return work_block->IsValid(BLOCK_VALID_SCRIPTS));
}

bool Manager::WorkBlockConnected(const CBlockIndex* pindex) const
{
    return WorkBlockConnected(m_chainman.GetConsensus().pqcl.chainlocks, pindex, pindex->nHeight);
}

bool Manager::IsSyncing() const { return m_chainman.IsInitialBlockDownload(); }

QuorumCPtr Manager::GetQuorum(const Consensus::PQQuorumParams& params, const CBlockIndex* pindex, int height) const
{
    // The masternode list of a block that was never connected here does not exist, and asking
    // for it would not say so: a header-only branch must not be judged by an empty list.
    if (pindex == nullptr || !WorkBlockConnected(params, pindex, height)) return nullptr;
    return m_quorums.GetQuorum(params, m_chainman.GetConsensus().pqcl.scheme, pindex, height);
}

QuorumCPtr Manager::GetQuorumForBlock(const CBlockIndex* pindex) const
{
    if (pindex == nullptr) return nullptr;
    return GetQuorum(m_chainman.GetConsensus().pqcl.chainlocks, pindex, pindex->nHeight);
}

void Manager::Start()
{
    const CBlockIndex* const tip{WITH_LOCK(::cs_main, return m_chainman.ActiveChain().Tip())};
    m_tip_height = tip ? tip->nHeight : -1;
    const Stages stages{pqattest::GetStages(tip, m_chainman)};
    m_chainlocks.SetCertificatesEnforced(tip != nullptr && stages.Enforced(tip->nHeight));

    CertCPtr best;
    {
        LOCK(m_mutex);
        int32_t best_height{-1};
        CChainLockCert cert;
        CDBWrapper* const db{OpenDb(/*create=*/false)};
        if (db == nullptr || !db->Read(DB_BEST, best_height) || !db->Read(std::make_pair(DB_CERT, best_height), cert)) {
            return;
        }
        best = std::make_shared<const CChainLockCert>(std::move(cert));
    }
    // What is on disk was verified when it was stored. It still has to name a block of this
    // node's block index, and a certificate from before a deeper reorg of an unenforced
    // height is simply no longer the best.
    const CBlockIndex* const pindex{LookupBlock(best->blockHash)};
    if (pindex == nullptr || pindex->nHeight != best->nHeight) return;
    {
        LOCK(m_mutex);
        m_best_cert = best;
        m_certs.emplace(best->GetInvId(), best);
    }
    LogPrintf("pqattest::Manager::%s -- loaded best certificate %s\n", __func__, best->ToString());
    EnforceIfDue(*best, pindex);
}

void Manager::EnforceIfDue(const CChainLockCert& cert, const CBlockIndex* pindex) const
{
    if (m_clhandler == nullptr || !GetStages().Enforced(cert.nHeight)) return;
    m_clhandler->ProcessCertificateLock(chainlock::ChainLockSig{cert.nHeight, cert.blockHash, CBLSSignature{}},
                                        cert.GetHash(), pindex);
}

void Manager::AddPending(Pending&& pending)
{
    // A peer can make this node wait for blocks that do not exist. It displaces its own
    // waiting objects first, so that it cannot flush what honest peers sent.
    if (pending.from != -1) {
        const auto from_peer = [&](const Pending& other) { return other.from == pending.from; };
        if (std::ranges::count_if(m_pending, from_peer) >= MAX_PENDING_PER_PEER) {
            m_pending.erase(std::ranges::find_if(m_pending, from_peer));
        }
    }
    if (m_pending.size() >= MAX_PENDING) m_pending.pop_front();
    m_pending.push_back(std::move(pending));
}

void Manager::WriteCertificate(const CChainLockCert& cert)
{
    // A certificate that cannot be stored still locks its block for as long as this process
    // runs. The disk is the environment's to fail: say so and go on.
    try {
        CDBWrapper* const db{OpenDb(/*create=*/true)};
        if (db == nullptr) return;
        CDBBatch batch{*db};
        batch.Write(std::make_pair(DB_CERT, cert.nHeight), cert);
        batch.Write(DB_BEST, cert.nHeight);
        if (m_keep_certificates > 0) {
            // Nothing is stored below the first certificate this database gets.
            int32_t pruned_below{cert.nHeight};
            db->Read(DB_PRUNED_BELOW, pruned_below);
            const int32_t keep_from{cert.nHeight - m_keep_certificates};
            // Bounded per call, so that a long gap is worked off over several certificates.
            for (int i = 0; i < 64 && pruned_below < keep_from; ++i, ++pruned_below) {
                batch.Erase(std::make_pair(DB_CERT, pruned_below));
            }
            batch.Write(DB_PRUNED_BELOW, pruned_below);
        }
        // Synced: after a restart the lock must still be there to be enforced.
        db->WriteBatch(batch, /*fSync=*/true);
    } catch (const std::exception& e) {
        LogPrintf("pqattest::Manager::%s -- ERROR: certificate for height %d not stored: %s\n", __func__, cert.nHeight,
                  e.what());
    }
}

void Manager::Prune(int tip_height)
{
    // By the tip alone: while no certificate forms, what was collected for blocks left behind
    // must still go.
    const int best_height{m_best_cert ? m_best_cert->nHeight : -1};
    const int keep_from{tip_height - KEEP_ATTESTATION_DEPTH};
    std::erase_if(m_sets, [&](const auto& entry) { return entry.first.height < keep_from; });
    std::erase_if(m_attestations, [&](const auto& entry) { return entry.second.nHeight < keep_from; });
    std::erase_if(m_member_votes, [&](const auto& entry) { return entry.first.first < keep_from; });
    std::erase_if(m_seen, [&](const auto& entry) { return entry.second < keep_from; });
    std::erase_if(m_certs, [&](const auto& entry) { return entry.second->nHeight < best_height - KEEP_CERTS_IN_MEMORY; });
    // A waiting certificate may name a block far below this node's tip, on the branch this
    // node should be on: it goes only when a certificate above it has been accepted.
    std::erase_if(m_pending, [&](const Pending& pending) {
        return pending.attestation ? pending.attestation->nHeight < keep_from : pending.cert->nHeight <= best_height;
    });
}

MessageProcessingResult Manager::ProcessAttestation(NodeId from, const CAttestation& attestation)
{
    const uint256 hash{attestation.GetInvId()};
    MessageProcessingResult ret;
    if (from != -1) ret.m_to_erase = CInv{MSG_PQCL_ATT, hash};

    if (!GetStages().Active(attestation.nHeight)) return ret;
    {
        LOCK(m_mutex);
        if (m_attestations.count(hash) != 0 || m_seen.count(hash) != 0) return ret;
        if (m_best_cert && attestation.nHeight <= m_best_cert->nHeight) {
            m_seen.emplace(hash, attestation.nHeight);
            return ret;
        }
    }
    // Neither far ahead nor of a block left behind: no certificate for it would be of use.
    if (attestation.nHeight > m_tip_height + MAX_HEIGHT_AHEAD ||
        attestation.nHeight < m_tip_height - KEEP_ATTESTATION_DEPTH) {
        return ret;
    }

    const auto invalid = [&](const std::string& why) {
        LogPrint(BCLog::PQCL, "pqattest::Manager::ProcessAttestation -- invalid %s: %s, peer=%d\n",
                 attestation.ToString(), why, from);
        if (from != -1) ret.m_error = MisbehavingError{INVALID_OBJECT_MISBEHAVIOR_SCORE, "invalid pqclatt"};
        return ret;
    };

    const CBlockIndex* const pindex{LookupBlock(attestation.blockHash)};
    if (pindex == nullptr) {
        LOCK(m_mutex);
        AddPending({from, attestation, nullptr, attestation.blockHash});
        return ret;
    }
    if (pindex->nHeight != attestation.nHeight) return invalid("height does not match the block");
    const QuorumCPtr quorum{GetQuorumForBlock(pindex)};
    // Without the masternode list of the work block there is nothing to judge the signature by.
    if (!quorum) return ret;
    if (!quorum->IsValid()) return invalid("no quorum in this cycle");
    int member{-1};
    if (const CertError error{VerifyAttestationMessage(attestation, *quorum, m_chain_id, member)}; error != CertError::OK) {
        return invalid(CertErrorString(error));
    }

    CertCPtr assembled;
    {
        LOCK(m_mutex);
        if (m_attestations.count(hash) != 0) return ret;
        const auto [vote, first_vote]{
            m_member_votes.emplace(std::make_pair(attestation.nHeight, attestation.proTxHash), attestation.blockHash)};
        if (!first_vote && vote->second != attestation.blockHash) {
            ++m_equivocations;
            LogPrintf("pqattest::Manager::%s -- EQUIVOCATION: masternode %s attested %s and %s at height %d\n",
                      __func__, attestation.proTxHash.ToString(), vote->second.ToString(),
                      attestation.blockHash.ToString(), attestation.nHeight);
        }
        AttestationSet& set{m_sets[BlockKey{attestation.nHeight, attestation.blockHash}]};
        if (!set.quorum) set.quorum = quorum;
        if (!set.sigs.emplace(member, attestation.vchSig).second) return ret;
        m_attestations.emplace(hash, attestation);
        if (!set.certified && set.sigs.size() >= static_cast<size_t>(quorum->params.threshold) &&
            (!m_best_cert || attestation.nHeight > m_best_cert->nHeight)) {
            auto cert{std::make_shared<CChainLockCert>()};
            cert->scheme = quorum->scheme;
            cert->nHeight = attestation.nHeight;
            cert->blockHash = attestation.blockHash;
            cert->signers.assign(quorum->members.size(), false);
            for (const auto& [index, sig] : set.sigs) {
                cert->signers[index] = true;
                cert->sigs.push_back(sig);
            }
            set.certified = true;
            assembled = std::move(cert);
        }
    }
    LogPrint(BCLog::PQCL, "pqattest::Manager::%s -- accepted %s, member=%d, peer=%d\n", __func__,
             attestation.ToString(), member, from);
    ret.m_inventory.emplace_back(MSG_PQCL_ATT, hash);
    if (assembled) {
        // Every signature in it was verified on the way in.
        if (AcceptCertificate(assembled, /*verified=*/true, nullptr) == Outcome::ACCEPTED) {
            ret.m_inventory.emplace_back(MSG_PQCL_CERT, assembled->GetInvId());
        }
    }
    return ret;
}

Manager::Outcome Manager::AcceptCertificate(const CertCPtr& cert, bool verified, std::string* error)
{
    const uint256 cert_id{cert->GetInvId()};
    const auto result = [&](Outcome outcome, const std::string& why) {
        if (error != nullptr) *error = why;
        return outcome;
    };
    if (!GetStages().Active(cert->nHeight)) return result(Outcome::IGNORED, "pqcl is not active at this height");
    {
        LOCK(m_mutex);
        if (m_certs.count(cert_id) != 0) return result(Outcome::IGNORED, "already have a certificate for this block");
        if (m_best_cert && cert->nHeight <= m_best_cert->nHeight) {
            m_seen.emplace(cert_id, cert->nHeight);
            return result(Outcome::IGNORED, "not above the best certificate");
        }
    }
    const CBlockIndex* const pindex{LookupBlock(cert->blockHash)};
    if (pindex == nullptr) return result(Outcome::PENDING, "block not known yet");
    if (pindex->nHeight != cert->nHeight) return result(Outcome::INVALID, "height does not match the block");
    if (!verified) {
        const QuorumCPtr quorum{GetQuorumForBlock(pindex)};
        if (!quorum) {
            // A branch this node has not connected up to the work block yet, or a list it does not keep,
            // or a height before any work block
            const bool can_wait{!WorkBlockConnected(pindex) &&
                                CycleHeight(m_chainman.GetConsensus().pqcl.chainlocks, pindex->nHeight) >= WORK_DEPTH};
            return result(can_wait ? Outcome::PENDING : Outcome::IGNORED,
                          "masternode list of the work block is not available");
        }
        if (const CertError cert_error{pqattest::VerifyCertificate(*cert, *quorum, m_chain_id)};
            cert_error != CertError::OK) {
            return result(Outcome::INVALID, CertErrorString(cert_error));
        }
    }
    {
        LOCK(m_mutex);
        if (m_best_cert && cert->nHeight <= m_best_cert->nHeight) {
            return result(Outcome::IGNORED, "not above the best certificate");
        }
        m_best_cert = cert;
        m_certs.emplace(cert_id, cert);
        WriteCertificate(*cert);
    }
    LogPrint(BCLog::PQCL, "pqattest::Manager::%s -- new best certificate %s, hash=%s\n", __func__, cert->ToString(),
             cert->GetHash().ToString());
    EnforceIfDue(*cert, pindex);
    return result(Outcome::ACCEPTED, "");
}

MessageProcessingResult Manager::ProcessCertificate(NodeId from, const CChainLockCert& cert, std::string* error)
{
    const uint256 hash{cert.GetInvId()};
    MessageProcessingResult ret;
    if (from != -1) ret.m_to_erase = CInv{MSG_PQCL_CERT, hash};
    if (WITH_LOCK(m_mutex, return m_seen.count(hash) != 0)) {
        if (error != nullptr) *error = "already seen";
        return ret;
    }
    const auto shared{std::make_shared<const CChainLockCert>(cert)};
    std::string why;
    switch (AcceptCertificate(shared, /*verified=*/false, &why)) {
    case Outcome::ACCEPTED:
        ret.m_inventory.emplace_back(MSG_PQCL_CERT, hash);
        break;
    case Outcome::PENDING: {
        LOCK(m_mutex);
        AddPending({from, std::nullopt, shared, cert.blockHash});
        break;
    }
    case Outcome::INVALID:
        LogPrint(BCLog::PQCL, "pqattest::Manager::%s -- invalid %s: %s, peer=%d\n", __func__, cert.ToString(), why, from);
        if (from != -1) ret.m_error = MisbehavingError{INVALID_OBJECT_MISBEHAVIOR_SCORE, "invalid pqclcert"};
        break;
    case Outcome::IGNORED:
        break;
    }
    if (error != nullptr) *error = why;
    return ret;
}

bool Manager::VerifyCertificate(const CChainLockCert& cert, std::string& error) const
{
    if (!GetStages().Active(cert.nHeight)) {
        error = "pqcl is not active at this height";
        return false;
    }
    const CBlockIndex* const pindex{LookupBlock(cert.blockHash)};
    if (pindex == nullptr) {
        error = "block not known";
        return false;
    }
    if (pindex->nHeight != cert.nHeight) {
        error = "height does not match the block";
        return false;
    }
    const QuorumCPtr quorum{GetQuorumForBlock(pindex)};
    if (!quorum) {
        error = "masternode list of the work block is not available";
        return false;
    }
    const CertError cert_error{pqattest::VerifyCertificate(cert, *quorum, m_chain_id)};
    error = cert_error == CertError::OK ? "" : CertErrorString(cert_error);
    return cert_error == CertError::OK;
}

bool Manager::AlreadyHave(const CInv& inv) const
{
    LOCK(m_mutex);
    if (m_seen.count(inv.hash) != 0) return true;
    if (inv.type == MSG_PQCL_ATT) return m_attestations.count(inv.hash) != 0;
    if (inv.type == MSG_PQCL_CERT) return m_certs.count(inv.hash) != 0;
    return false;
}

std::optional<CAttestation> Manager::GetAttestation(const uint256& hash) const
{
    LOCK(m_mutex);
    const auto it{m_attestations.find(hash)};
    return it == m_attestations.end() ? std::nullopt : std::make_optional(it->second);
}

CertCPtr Manager::GetCertificateById(const uint256& id) const
{
    LOCK(m_mutex);
    const auto it{m_certs.find(id)};
    return it == m_certs.end() ? nullptr : it->second;
}

CertCPtr Manager::GetCertificate(const uint256& hash) const
{
    LOCK(m_mutex);
    for (const auto& [_, cert] : m_certs) {
        if (cert->GetHash() == hash) return cert;
    }
    return nullptr;
}

CertCPtr Manager::GetBestCertificate() const
{
    LOCK(m_mutex);
    return m_best_cert;
}

CertCPtr Manager::GetCertificateForHeight(int height) const
{
    LOCK(m_mutex);
    if (m_best_cert && m_best_cert->nHeight == height) return m_best_cert;
    CChainLockCert cert;
    CDBWrapper* const db{OpenDb(/*create=*/false)};
    if (db == nullptr || !db->Read(std::make_pair(DB_CERT, int32_t{height}), cert)) return nullptr;
    return std::make_shared<const CChainLockCert>(std::move(cert));
}

CertCPtr Manager::GetCertificateForBlock(int height, const uint256& block_hash) const
{
    const CertCPtr cert{GetCertificateForHeight(height)};
    return cert && cert->blockHash == block_hash ? cert : nullptr;
}

std::vector<std::pair<NodeId, MessageProcessingResult>> Manager::UpdatedBlockTip(const CBlockIndex* tip)
{
    std::vector<std::pair<NodeId, MessageProcessingResult>> results;
    if (tip == nullptr) return results;
    m_tip_height = tip->nHeight;
    const bool enforced{pqattest::GetStages(tip, m_chainman).Enforced(tip->nHeight)};
    m_chainlocks.SetCertificatesEnforced(enforced);
    const CertCPtr best { WITH_LOCK(m_mutex, Prune(tip->nHeight); return m_best_cert) };
    // A certificate accepted before the tip reached the enforcement height locks nothing until
    // then, and the handler drops its lock when enforcement switches ChainLocks on.
    if (enforced && best && m_chainlocks.GetBestChainLockHeight() < best->nHeight) {
        if (const CBlockIndex* const pindex{LookupBlock(best->blockHash)}) EnforceIfDue(*best, pindex);
    }
    return RetryPending();
}

bool Manager::HasPending(const uint256& block_hash) const
{
    LOCK(m_mutex);
    return std::ranges::any_of(m_pending, [&](const Pending& pending) { return pending.block_hash == block_hash; });
}

std::vector<std::pair<NodeId, MessageProcessingResult>> Manager::RetryPending()
{
    std::vector<std::pair<NodeId, MessageProcessingResult>> results;
    std::deque<Pending> pending_objects;
    WITH_LOCK(m_mutex, pending_objects.swap(m_pending));
    if (pending_objects.empty()) return results;
    std::deque<Pending> ready;
    std::deque<Pending> waiting;
    for (auto& pending : pending_objects) {
        const CBlockIndex* const pindex{LookupBlock(pending.block_hash)};
        (pindex != nullptr && WorkBlockConnected(pindex) ? ready : waiting).push_back(std::move(pending));
    }
    if (!waiting.empty()) {
        LOCK(m_mutex);
        // What arrived in between is newer than what was taken out
        for (auto it{waiting.rbegin()}; it != waiting.rend() && m_pending.size() < MAX_PENDING; ++it) {
            m_pending.push_front(std::move(*it));
        }
    }
    for (const auto& pending : ready) {
        results.emplace_back(pending.from, pending.attestation ? ProcessAttestation(pending.from, *pending.attestation)
                                                               : ProcessCertificate(pending.from, *pending.cert));
    }
    return results;
}

UniValue Manager::GetInfo() const
{
    LOCK(m_mutex);
    UniValue obj{UniValue::VOBJ};
    if (m_best_cert) {
        obj.pushKV("bestCertificate", m_best_cert->ToJson());
    }
    obj.pushKV("attestationSets", static_cast<uint64_t>(m_sets.size()));
    obj.pushKV("attestations", static_cast<uint64_t>(m_attestations.size()));
    obj.pushKV("pending", static_cast<uint64_t>(m_pending.size()));
    obj.pushKV("equivocations", m_equivocations);
    return obj;
}

} // namespace pqattest

// Copyright (c) 2023-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_ASSETLOCKTX_H
#define BITCOIN_EVO_ASSETLOCKTX_H

#include <bls/bls.h>
#include <consensus/amount.h>
#include <gsl/pointers.h>
#include <kernel/cs_main.h> // IWYU pragma: export
#include <llmq/params.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <sync.h>
#include <threadsafety.h>
#include <univalue.h>

#include <optional>
#include <vector>

class CBlockIndex;
class CChain;
class CRangesSet;
class TxValidationState;
struct RPCResult;
namespace llmq {
class CQuorumManager;
} // namespace llmq
namespace node {
class BlockManager;
} // namespace node

class CAssetLockPayload
{
public:
    static constexpr uint8_t INITIAL_VERSION = 1;
    static constexpr uint8_t CURRENT_VERSION = 2;
    static constexpr auto SPECIALTX_TYPE = TRANSACTION_ASSET_LOCK;

private:
    uint8_t nVersion{CURRENT_VERSION};
    std::vector<CTxOut> creditOutputs;

public:
    explicit CAssetLockPayload(const std::vector<CTxOut>& creditOutputs, uint8_t nVersion = CURRENT_VERSION) :
        nVersion(nVersion), creditOutputs(creditOutputs)
    {}

    CAssetLockPayload() = default;

    SERIALIZE_METHODS(CAssetLockPayload, obj)
    {
        READWRITE(
            obj.nVersion,
            obj.creditOutputs
        );
    }

    std::string ToString() const;

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson() const;

    // getters
    uint8_t getVersion() const
    {
        return nVersion;
    }

    const std::vector<CTxOut>& getCreditOutputs() const
    {
        return creditOutputs;
    }
};

class CAssetUnlockPayload
{
public:
    static constexpr uint8_t INITIAL_VERSION = 1;
    /** Serialized identically to version 1, but the transaction hash excludes the quorum signing
     *  info (requestedHeight, quorumHash, quorumSig) so every re-signed instance of one withdrawal
     *  shares one txid; see IsAssetUnlockWithStableTxid(). Gated on DEPLOYMENT_V24. */
    static constexpr uint8_t CURRENT_VERSION = 2;
    /** With a scheme id and a proof where the BLS signature was, so that a quorum of another
     *  scheme can authorise the withdrawal. The txid excludes the signing info as in version 2.
     *  Valid from the shadow stage of DEPLOYMENT_P384TVRF. */
    static constexpr uint8_t PROOF_VERSION = ASSET_UNLOCK_PROOF_VERSION;
    //! The quorum signature scheme of a version 3 payload's proof
    enum Scheme : uint8_t {
        //! A 96-byte BLS12-381 threshold signature of the Platform quorum type
        SCHEME_BLS = 0,
        //! A certificate of the P-384 Platform quorum type
        SCHEME_P384_TVRF = 1,
    };
    static constexpr auto SPECIALTX_TYPE = TRANSACTION_ASSET_UNLOCK;
    static_assert(CURRENT_VERSION >= ASSET_UNLOCK_STABLE_TXID_VERSION);

    static constexpr size_t MAXIMUM_WITHDRAWALS = 32;

private:
    uint8_t nVersion{CURRENT_VERSION};
    uint64_t index{0};
    uint32_t fee{0};
    uint32_t requestedHeight{0};
    uint256 quorumHash{0};
    CBLSSignature quorumSig{};
    uint8_t schemeId{SCHEME_BLS};
    std::vector<uint8_t> proof;

public:
    CAssetUnlockPayload(uint8_t nVersion, uint64_t index, uint32_t fee, uint32_t requestedHeight,
            uint256 quorumHash, CBLSSignature quorumSig) :
        nVersion(nVersion),
        index(index),
        fee(fee),
        requestedHeight(requestedHeight),
        quorumHash(quorumHash),
        quorumSig(quorumSig)
    {}

    //! A version 3 payload
    CAssetUnlockPayload(uint64_t index, uint32_t fee, uint32_t requestedHeight, uint256 quorumHash, uint8_t scheme_id,
                        std::vector<uint8_t> proof) :
        nVersion(PROOF_VERSION),
        index(index),
        fee(fee),
        requestedHeight(requestedHeight),
        quorumHash(quorumHash),
        schemeId(scheme_id),
        proof(std::move(proof))
    {}

    CAssetUnlockPayload() = default;

    SERIALIZE_METHODS(CAssetUnlockPayload, obj)
    {
        READWRITE(
            obj.nVersion,
            obj.index,
            obj.fee,
            obj.requestedHeight,
            obj.quorumHash
        );
        if (obj.nVersion >= PROOF_VERSION && Consensus::P384Possible()) {
            READWRITE(obj.schemeId, obj.proof);
        } else {
            READWRITE(obj.quorumSig);
        }
    }

    [[nodiscard]] bool HasProof() const { return nVersion >= PROOF_VERSION; }
    [[nodiscard]] uint8_t getSchemeId() const { return schemeId; }
    [[nodiscard]] const std::vector<uint8_t>& getProof() const { return proof; }

    std::string ToString() const;

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson() const;

    bool VerifySig(const llmq::CQuorumManager& qman, const uint256& msgHash, gsl::not_null<const CBlockIndex*> pindexTip, TxValidationState& state, bool check_sigs) const;
    bool VerifySig(const llmq::CQuorumManager& qman, const CChain& chain, const uint256& msgHash,
                   gsl::not_null<const CBlockIndex*> pindexTip, TxValidationState& state, bool check_sigs) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    // getters
    uint8_t getVersion() const
    {
        return nVersion;
    }

    uint64_t getIndex() const
    {
        return index;
    }

    uint32_t getFee() const
    {
        return fee;
    }

    uint32_t getRequestedHeight() const
    {
        return requestedHeight;
    }

    const uint256& getQuorumHash() const
    {
        return quorumHash;
    }

    const CBLSSignature& getQuorumSig() const
    {
        return quorumSig;
    }

    // used by mempool to know when possible to drop a transaction as expired
    static constexpr int HEIGHT_DIFF_EXPIRING = 48;
    int getHeightToExpiry() const
    {
        return requestedHeight + HEIGHT_DIFF_EXPIRING;
    }
};

bool CheckAssetLockTx(const CTransaction& tx, TxValidationState& state, bool is_v24_active);
/**
 * A version 3 payload is valid from the shadow stage of the P-384 deployment (`is_p384_shadow`).
 * From its exclusive stage only a version 3 payload with a P-384 proof is valid.
 */
bool CheckAssetUnlockTx(const node::BlockManager& blockman, const llmq::CQuorumManager& qman, const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev, const std::optional<CRangesSet>& indexes, bool is_v24_active, TxValidationState& state, bool check_sigs = true, bool is_p384_shadow = false, bool is_p384_exclusive = false);
bool CheckAssetUnlockTx(const node::BlockManager& blockman, const llmq::CQuorumManager& qman, const CChain& chain,
                        const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                        const std::optional<CRangesSet>& indexes, bool is_v24_active, TxValidationState& state,
                        bool check_sigs = true, bool is_p384_shadow = false, bool is_p384_exclusive = false)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
bool GetAssetUnlockFee(const CTransaction& tx, CAmount& txfee, TxValidationState& state);

#endif // BITCOIN_EVO_ASSETLOCKTX_H

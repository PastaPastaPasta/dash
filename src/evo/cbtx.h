// Copyright (c) 2017-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_CBTX_H
#define BITCOIN_EVO_CBTX_H

#include <bls/bls.h>

#include <llmq/params.h>
#include <primitives/transaction.h>
#include <tvrf/lazy.h>

#include <univalue.h>

#include <algorithm>
#include <array>
#include <optional>
#include <string>

class BlockValidationState;
class CBlock;
class CBlockIndex;
class CDeterministicMNList;
class TxValidationState;
struct RPCResult;

namespace node {
class BlockManager;
} // namespace node

namespace llmq {
class CQuorumBlockProcessor;
}// namespace llmq

// coinbase transaction
class CCbTx
{
public:
    enum class Version : uint16_t {
        INVALID = 0,
        MERKLE_ROOT_MNLIST = 1,
        MERKLE_ROOT_QUORUMS = 2,
        CLSIG_AND_BALANCE = 3,
        MERKLE_ROOT_ASSETUNLOCKS = 4,
        P384_CHAINLOCK = 5,
        UNKNOWN,
    };
    //! A coinbase that carries a P-384 ChainLock for the first time carries one of the block
    //! before it or of the one before that (height difference 0 or 1); otherwise it repeats the
    //! previous coinbase's.
    static constexpr uint32_t MAX_NEW_P384_CHAINLOCK_HEIGHT_DIFF{1};


    static constexpr auto SPECIALTX_TYPE = TRANSACTION_COINBASE;
    Version nVersion{Version::MERKLE_ROOT_QUORUMS};
    int32_t nHeight{0};
    uint256 merkleRootMNList;
    uint256 merkleRootQuorums;
    uint32_t bestCLHeightDiff{0};
    CBLSLazySignature bestCLSignature;
    CAmount creditPoolBalance{0};
    /** Merkle root over the instance hashes of the block's version 2+ asset unlock transactions
     *  (block order; null when there are none). Their txids exclude the quorum signing info, so
     *  the block's merkle root does not commit to it; this root restores that commitment. */
    uint256 merkleRootAssetUnlocks;
    /**
     * The best ChainLock of the P-384 quorum type known to the miner, appended to the payload
     * so that nothing before it moves. p384BestCLOutput is the VRF output its certificates
     * combine to, as a compressed point, or all zero when there is none. The certificate itself
     * is in the first block that carries a ChainLock; a block that repeats the previous block's
     * ChainLock repeats the output and has a null certificate.
     */
    uint32_t p384BestCLHeightDiff{0};
    std::array<uint8_t, p384::POINT_SIZE> p384BestCLOutput{};
    tvrf::LazyCertificate p384BestCLCert;

    [[nodiscard]] bool HasP384ChainLock() const
    {
        return nVersion >= Version::P384_CHAINLOCK && std::ranges::any_of(p384BestCLOutput, [](uint8_t b) { return b != 0; });
    }

    SERIALIZE_METHODS(CCbTx, obj)
    {
        READWRITE(obj.nVersion, obj.nHeight, obj.merkleRootMNList);

        if (obj.nVersion >= Version::MERKLE_ROOT_QUORUMS) {
            READWRITE(obj.merkleRootQuorums);
            if (obj.nVersion >= Version::CLSIG_AND_BALANCE) {
                READWRITE(COMPACTSIZE(obj.bestCLHeightDiff));
                READWRITE(obj.bestCLSignature);
                READWRITE(obj.creditPoolBalance);
                if (obj.nVersion >= Version::MERKLE_ROOT_ASSETUNLOCKS) {
                    READWRITE(obj.merkleRootAssetUnlocks);
                    if (obj.nVersion >= Version::P384_CHAINLOCK && Consensus::P384Possible()) {
                        READWRITE(COMPACTSIZE(obj.p384BestCLHeightDiff), Span{obj.p384BestCLOutput}, obj.p384BestCLCert);
                    }
                }
            }
        }

    }

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    std::string ToString() const;

    [[nodiscard]] UniValue ToJson() const;
};
template<> struct is_serializable_enum<CCbTx::Version> : std::true_type {};

bool CheckCbTx(const CCbTx& cbTx, const CBlockIndex* pindexPrev, bool is_v24_active, bool is_p384_shadow, TxValidationState& state);

bool CalcCbTxMerkleRootQuorums(const CBlock& block, const CBlockIndex* pindexPrev,
                               const llmq::CQuorumBlockProcessor& quorum_block_processor, uint256& merkleRootRet,
                               BlockValidationState& state);
uint256 CalcCbTxMerkleRootAssetUnlocks(const CBlock& block);

/** Decode a coinbase's CbTx payload; nothing may follow it. The ChainLock
 *  signature is decoded on first use, as in block validation. */
std::optional<CCbTx> DecodeCbTxPayload(const CTransaction& tx);
std::optional<std::pair<CBLSSignature, uint32_t>> GetNonNullCoinbaseChainlock(const node::BlockManager& blockman, const CBlockIndex* pindex);
std::optional<std::pair<CBLSSignature, uint32_t>> GetNonNullCoinbaseChainlock(const CBlock& block, int32_t height);
//! The VRF output of the P-384 ChainLock a version 5 coinbase carries, if it carries one
std::optional<std::array<uint8_t, p384::POINT_SIZE>> GetCoinbaseP384Output(const CBlock& block, int32_t height);

#endif // BITCOIN_EVO_CBTX_H

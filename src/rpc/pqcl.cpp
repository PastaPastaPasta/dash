// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <rpc/pqcl.h>

#include <chain.h>
#include <chainlock/chainlock.h>
#include <chainparams.h>
#include <core_io.h>
#include <evo/deterministicmns.h>
#include <evo/dmnstate.h>
#include <evo/evochainstate.h>
#include <net_processing.h>
#include <node/context.h>
#include <pqattest/deployment.h>
#include <pqattest/keystore.h>
#include <pqattest/manager.h>
#include <pqattest/protx.h>
#include <pqattest/protx_check.h>
#include <pqattest/registration.h>
#include <pqattest/signer.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <shutdown.h>
#include <streams.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <validation.h>

#include <univalue.h>

using node::NodeContext;

namespace {

pqattest::Manager& EnsureManager(const NodeContext& node)
{
    if (!node.pqcl_manager) throw JSONRPCError(RPC_INTERNAL_ERROR, "Attestation manager not available");
    return *node.pqcl_manager;
}

pqattest::KeyStore& EnsureKeyStore(const NodeContext& node)
{
    if (!node.pqcl_keystore) throw JSONRPCError(RPC_INTERNAL_ERROR, "Attestation keystore not available");
    return *node.pqcl_keystore;
}

const CBlockIndex* ActiveTip(const NodeContext& node)
{
    const ChainstateManager& chainman{EnsureChainman(node)};
    return WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip());
}

CDeterministicMNList TipList(const NodeContext& node)
{
    return EnsureChainman(node).ActiveEvo().dmnman->GetListAtChainTip();
}

template <typename T>
std::optional<T> DecodeHex(const std::string& hex)
{
    if (!IsHex(hex)) return std::nullopt;
    const std::vector<unsigned char> bytes{ParseHex(hex)};
    DataStream stream{bytes};
    try {
        T object;
        stream >> object;
        if (!stream.empty()) return std::nullopt;
        return object;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

template <typename T>
std::string EncodeHex(const T& object)
{
    DataStream stream{};
    stream << object;
    return HexStr(stream);
}

std::string SchemeString(uint8_t scheme)
{
    return pqattest::IsValidScheme(scheme) ? std::string{pqattest::SchemeName(static_cast<pqattest::Scheme>(scheme))}
                                           : strprintf("unknown-%d", scheme);
}

UniValue QuorumParamsToJson(const Consensus::PQQuorumParams& params)
{
    UniValue obj{UniValue::VOBJ};
    obj.pushKV("type", static_cast<int>(params.type));
    obj.pushKV("name", std::string{params.name});
    obj.pushKV("size", params.size);
    obj.pushKV("threshold", params.threshold);
    obj.pushKV("cycleLength", params.cycleLength);
    obj.pushKV("evoOnly", params.evoOnly);
    return obj;
}

UniValue QuorumToJson(const pqattest::Quorum& quorum, const CBlockIndex* cycle_block)
{
    UniValue obj{UniValue::VOBJ};
    obj.pushKV("height", quorum.cycleHeight);
    obj.pushKV("type", std::string{quorum.params.name});
    obj.pushKV("llmqType", static_cast<int>(quorum.params.type));
    // The first block of the cycle names the quorum, as the first block of a DKG names an LLMQ.
    // The members are known eight blocks before it exists.
    if (cycle_block != nullptr) obj.pushKV("quorumHash", cycle_block->GetBlockHash().ToString());
    obj.pushKV("quorumIndex", 0);
    obj.pushKV("lastHeight", quorum.LastHeight());
    obj.pushKV("workBlockHash", quorum.workBlock->GetBlockHash().ToString());
    obj.pushKV("workBlockHeight", quorum.workBlock->nHeight);
    obj.pushKV("modifier", quorum.modifier.ToString());
    obj.pushKV("scheme", SchemeString(quorum.scheme));
    obj.pushKV("schemeId", quorum.scheme);
    obj.pushKV("size", quorum.params.size);
    obj.pushKV("threshold", quorum.params.threshold);
    obj.pushKV("valid", quorum.IsValid());
    UniValue members{UniValue::VARR};
    for (const auto& member : quorum.members) {
        UniValue mo{UniValue::VOBJ};
        mo.pushKV("proTxHash", member.dmn->proTxHash.ToString());
        mo.pushKV("addresses", GetNetInfoWithLegacyFields(*member.dmn->pdmnState, member.dmn->nType));
        mo.pushKV("pubKeyOperator", member.dmn->pdmnState->OperatorKey().ToString());
        mo.pushKV("valid", true);
        mo.pushKV("attestationKey", member.key->ToJson());
        members.push_back(mo);
    }
    obj.pushKV("members", members);
    return obj;
}

UniValue StagesToJson(const pqattest::Stages& stages)
{
    const auto height = [](int value) {
        return value == pqattest::Stages::NEVER ? UniValue{UniValue::VNULL} : UniValue{value};
    };
    UniValue obj{UniValue::VOBJ};
    obj.pushKV("activationHeight", height(stages.activation));
    obj.pushKV("enforcementHeight", height(stages.enforcement));
    obj.pushKV("freezeHeight", height(stages.freeze));
    return obj;
}

RPCHelpMan pqcl_help()
{
    return RPCHelpMan{
        "pqcl",
        "Set of commands for masternode attestation keys and ChainLock certificates (deployment \"pqcl\").\n"
        "To get help on individual commands, use \"help pqcl command\".\n"
        "\nAvailable commands:\n"
        "  status        - Deployment stages, quorum parameters, best certificate and signer state\n"
        "  keygen        - Generate an attestation key on this node\n"
        "  listkeys      - List the attestation keys of this node\n"
        "  registration  - Create the registration of a key for a masternode (proof of possession)\n"
        "  authorize     - Sign the replacement of a registered key with the key it replaces\n"
        "  exit          - Sign that a registered key leaves its slot\n"
        "  quorum        - Show the attestation quorum of a height\n"
        "  getcert       - Return a ChainLock certificate\n"
        "  verifycert    - Verify a ChainLock certificate\n"
        "  submitcert    - Submit a ChainLock certificate\n"
        "  sign          - Sign a request in a named domain with this node's attestation key\n"
        "  verifysig     - Verify such a signature against a masternode's registered key\n",
        {
            {"command", RPCArg::Type::STR, RPCArg::Optional::NO, "The command to execute"},
        },
        RPCResults{},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Must be a valid command");
        },
    };
}

RPCHelpMan pqcl_status()
{
    return RPCHelpMan{
        "pqcl status",
        "Returns the state of the pqcl deployment on the active chain, the attestation quorum of the tip,\n"
        "the best ChainLock certificate and, on a masternode, what its signer last did.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ,
            "",
            "",
            {
                {RPCResult::Type::NUM, "height", "Height of the active tip"},
                {RPCResult::Type::BOOL, "active", "Whether attestation keys can be registered in the next block"},
                {RPCResult::Type::BOOL, "enforced", "Whether the ChainLock of the next block is a certificate"},
                {RPCResult::Type::BOOL, "frozen", "Whether registration by operator key has ended for the next block"},
                {RPCResult::Type::OBJ,
                 "stages",
                 "Heights at which each stage begins on this chain; null if not reached or never",
                 {},
                 /*skip_type_check=*/true},
                {RPCResult::Type::STR, "scheme", "Signature scheme of ChainLock certificates"},
                {RPCResult::Type::OBJ, "chainlocksQuorum", "Parameters of the ChainLock attestation quorum", {}, /*skip_type_check=*/true},
                {RPCResult::Type::OBJ, "platformQuorum", "Parameters of the Platform attestation quorum", {}, /*skip_type_check=*/true},
                {RPCResult::Type::NUM, "registeredKeys",
                 "Masternodes and departed attesters holding a key of the certificate scheme"},
                {RPCResult::Type::NUM, "departedAttesters",
                 "Holders of frozen keys that are no longer masternodes and keep their seats"},
                {RPCResult::Type::OBJ, "tipQuorum", /*optional=*/true, "The quorum that attests the tip", {}, /*skip_type_check=*/true},
                {RPCResult::Type::OBJ, "bestCertificate", /*optional=*/true, "The best certificate known", {}, /*skip_type_check=*/true},
                {RPCResult::Type::NUM, "attestationSets", "Blocks for which attestations are being collected"},
                {RPCResult::Type::NUM, "attestations", "Attestations held"},
                {RPCResult::Type::NUM, "pending", "Attestations and certificates waiting for their block"},
                {RPCResult::Type::NUM, "equivocations", "Times a masternode was seen attesting two blocks at one height"},
                {RPCResult::Type::NUM, "displacedLocks",
                 "Times a higher certificate replaced the best one without being on its chain"},
                {RPCResult::Type::NUM, "localKeys", "Attestation keys in this node's keystore"},
                {RPCResult::Type::STR, "signer", /*optional=*/true,
                 "Masternodes only: outcome of the last attestation attempt"},
            }},
        RPCExamples{HelpExampleCli("pqcl", "status")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            const ChainstateManager& chainman{EnsureChainman(node)};
            pqattest::Manager& manager{EnsureManager(node)};
            const CBlockIndex* const tip{ActiveTip(node)};
            const pqattest::Stages stages{pqattest::GetStages(tip, chainman)};
            const int next_height{tip ? tip->nHeight + 1 : 0};
            const Consensus::PQCLParams& params{chainman.GetConsensus().pqcl};

            UniValue ret{manager.GetInfo()};
            ret.pushKV("height", tip ? tip->nHeight : -1);
            ret.pushKV("active", stages.Active(next_height));
            ret.pushKV("enforced", stages.Enforced(next_height));
            ret.pushKV("frozen", stages.Frozen(next_height));
            ret.pushKV("stages", StagesToJson(stages));
            ret.pushKV("scheme", SchemeString(params.scheme));
            ret.pushKV("chainlocksQuorum", QuorumParamsToJson(params.chainlocks));
            ret.pushKV("platformQuorum", QuorumParamsToJson(params.platform));
            int registered{0};
            const auto tip_list{TipList(node)};
            tip_list.ForEachListedMN([&](const CDeterministicMN& dmn) {
                if (dmn.pdmnState->attKeys.Get(params.scheme) != nullptr) ++registered;
            });
            ret.pushKV("registeredKeys", registered);
            ret.pushKV("departedAttesters", static_cast<uint64_t>(tip_list.GetDepartedAttestersCount()));
            if (tip != nullptr && stages.Active(tip->nHeight)) {
                if (const auto quorum{manager.GetQuorumForBlock(tip)}) {
                    UniValue q{UniValue::VOBJ};
                    q.pushKV("cycleHeight", quorum->cycleHeight);
                    q.pushKV("valid", quorum->IsValid());
                    q.pushKV("members", static_cast<uint64_t>(quorum->members.size()));
                    ret.pushKV("tipQuorum", q);
                }
            }
            ret.pushKV("localKeys", static_cast<uint64_t>(EnsureKeyStore(node).All().size()));
            if (node.pqcl_signer) ret.pushKV("signer", node.pqcl_signer->LastStatus());
            return ret;
        },
    };
}

UniValue KeyToJson(const NodeContext& node, const pqattest::SigningKey& key)
{
    UniValue obj{UniValue::VOBJ};
    obj.pushKV("keyId", key.GetId().ToString());
    obj.pushKV("scheme", std::string{pqattest::SchemeName(key.GetScheme())});
    if (const auto height{key.XmssHeight()}) obj.pushKV("xmssHeight", *height);
    obj.pushKV("pubKey", HexStr(key.PubKey()));
    const auto info{key.GetInfo()};
    obj.pushKV("attestedHeights", static_cast<uint64_t>(info.attested_heights));
    if (info.highest_attested_height) obj.pushKV("highestAttestedHeight", *info.highest_attested_height);
    obj.pushKV("managementLeavesUsed", static_cast<uint64_t>(info.management_leaves_used));
    obj.pushKV("journalLost", info.journal_lost);
    if (info.floor) obj.pushKV("floor", *info.floor);
    if (const auto holder{pqattest::FindAttestationKeyHolder(TipList(node), key.GetId())}) {
        obj.pushKV("proTxHash", holder->proTxHash.ToString());
        const auto* registered{holder->pdmnState->attKeys.Get(static_cast<uint8_t>(key.GetScheme()))};
        if (registered != nullptr && registered->GetId() == key.GetId()) {
            obj.pushKV("startHeight", registered->StartHeight());
            if (registered->XmssHeight()) obj.pushKV("lastHeight", registered->LastHeight());
        }
    }
    return obj;
}

const std::vector<RPCResult> KEY_RESULT{
    {RPCResult::Type::STR_HEX, "keyId", "Hash identifying the public key"},
    {RPCResult::Type::STR, "scheme", "Signature scheme"},
    {RPCResult::Type::NUM, "xmssHeight", /*optional=*/true, "XMSS tree height"},
    {RPCResult::Type::STR_HEX, "pubKey", "The public key"},
    {RPCResult::Type::NUM, "attestedHeights", "Block heights this key has attested according to its journal"},
    {RPCResult::Type::NUM, "highestAttestedHeight", /*optional=*/true, "Highest of them"},
    {RPCResult::Type::NUM, "managementLeavesUsed", "XMSS management leaves used, of 16"},
    {RPCResult::Type::BOOL, "journalLost",
     "The signing journal was missing when the key was loaded: management leaves are disabled"},
    {RPCResult::Type::NUM, "floor", /*optional=*/true, "Heights below this are not attested unless the journal has them"},
    {RPCResult::Type::STR_HEX, "proTxHash", /*optional=*/true, "The masternode the key is registered for at the tip"},
    {RPCResult::Type::NUM, "startHeight", /*optional=*/true, "First height the registered key attests"},
    {RPCResult::Type::NUM, "lastHeight", /*optional=*/true, "Last height a registered XMSS key can attest"},
};

RPCHelpMan pqcl_keygen()
{
    return RPCHelpMan{
        "pqcl keygen",
        "Generates an attestation key and stores it in this node's keystore (<datadir>/pqcl/keys).\n"
        "An XMSS key is a tree of 2^height one-time keys, one per block height it will attest, and computing\n"
        "it takes about 2^height * 0.8 ms of CPU time: seconds for 10, a minute for 16, a quarter of an hour for 20.\n"
        "The key never leaves this node. Never copy a key directory to a second running node.\n",
        {
            {"scheme", RPCArg::Type::STR, RPCArg::Optional::NO, "\"mldsa65\" or \"xmss\""},
            {"xmss_height", RPCArg::Type::NUM, RPCArg::Default{16},
             "XMSS tree height: 10, 16 or 20. The key attests 2^height - 16 consecutive block heights."},
            {"threads", RPCArg::Type::NUM, RPCArg::DefaultHint{"up to 4"}, "Threads used to compute an XMSS tree"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", KEY_RESULT},
        RPCExamples{HelpExampleCli("pqcl", "keygen xmss 20") + HelpExampleCli("pqcl", "keygen mldsa65")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            const auto scheme{pqattest::SchemeFromName(request.params[0].get_str())};
            if (!scheme) throw JSONRPCError(RPC_INVALID_PARAMETER, "scheme must be \"mldsa65\" or \"xmss\"");
            const int xmss_height{request.params[1].isNull() ? 16 : request.params[1].getInt<int>()};
            if (*scheme == pqattest::Scheme::XMSS && !pqattest::xmss::IsSupportedHeight(xmss_height)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "xmss_height must be 10, 16 or 20");
            }
            const int threads{request.params[2].isNull() ? pqattest::DefaultKeyThreads() : request.params[2].getInt<int>()};
            if (threads < 1 || threads > 64)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "threads must be between 1 and 64");
            std::string error;
            const auto key{EnsureKeyStore(node).Generate(*scheme, xmss_height, threads, error,
                                                         [] { return ShutdownRequested(); })};
            if (!key) throw JSONRPCError(RPC_MISC_ERROR, "Key generation failed: " + error);
            return KeyToJson(node, *key);
        },
    };
}

RPCHelpMan pqcl_listkeys()
{
    return RPCHelpMan{
        "pqcl listkeys",
        "Lists the attestation keys in this node's keystore with what their journals record.\n",
        {},
        RPCResult{RPCResult::Type::ARR, "", "", {{RPCResult::Type::OBJ, "", "", KEY_RESULT}}},
        RPCExamples{HelpExampleCli("pqcl", "listkeys")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            UniValue ret{UniValue::VARR};
            for (const auto& key : EnsureKeyStore(node).All())
                ret.push_back(KeyToJson(node, *key));
            return ret;
        },
    };
}

std::shared_ptr<pqattest::SigningKey> EnsureKey(const NodeContext& node, const UniValue& param)
{
    const uint256 key_id{ParseHashV(param, "keyId")};
    auto key{EnsureKeyStore(node).Get(key_id)};
    if (!key) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Key not found in this node's keystore");
    return key;
}

/** The chain is the record of a key's registration that cannot be lost or restored from a
 *  backup: every key id that was ever registered, with its start height. A journal that does not
 *  know what the chain knows is older than the chain, and would hand out a management leaf a
 *  second time or bind the key's leaves to other heights. Management leaves are then switched off
 *  for good.
 *  Returns the start height the key was registered with, if it ever was. */
std::optional<int32_t> CheckJournalAgainstChain(const NodeContext& node, pqattest::SigningKey& key)
{
    const CDeterministicMNList tip_list{TipList(node)};
    const std::optional<int32_t> registered_start{tip_list.GetUsedAttestationKey(key.GetId())};
    if (!registered_start || key.GetScheme() != pqattest::Scheme::XMSS) return registered_start;

    bool stale{key.BoundStartHeight() != registered_start || key.GetInfo().management_leaves_used == 0};
    if (const auto holder{pqattest::FindAttestationKeyHolder(tip_list, key.GetId())}; holder && !stale) {
        const auto* const registered{holder->pdmnState->attKeys.Get(static_cast<uint8_t>(key.GetScheme()))};
        stale = !key.HasManagementRecord(pqattest::PopHash(pqattest::ChainId(EnsureChainman(node).GetConsensus()),
                                                           holder->proTxHash, *CHECK_NONFATAL(registered)));
    }
    if (stale && !key.GetInfo().journal_lost) {
        key.DisableManagement();
        throw JSONRPCError(RPC_MISC_ERROR,
                           "The journal of this key has no record of the key's own registration: it is older than the "
                           "chain. The key's management leaves are switched off; it can still attest.");
    }
    return registered_start;
}

//! Last block height an authorisation by an attestation key is good for
int32_t ParseAuthExpiry(const NodeContext& node, const UniValue& param)
{
    const CBlockIndex* const tip{ActiveTip(node)};
    const int tip_height{tip ? tip->nHeight : 0};
    const int expiry{param.isNull() ? tip_height + 576 : param.getInt<int>()};
    if (expiry <= tip_height || expiry > tip_height + CProUpAttTx::MAX_AUTH_VALIDITY) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           strprintf("expiry_height must be above the tip (%d) by at most %d blocks", tip_height,
                                     CProUpAttTx::MAX_AUTH_VALIDITY));
    }
    return expiry;
}

RPCHelpMan pqcl_registration()
{
    return RPCHelpMan{
        "pqcl registration",
        "Creates the registration of one of this node's attestation keys for a masternode: the key, the\n"
        "first block height it attests, and its proof of possession. The result goes to a wallet's\n"
        "\"protx pqcl_register\", which pays for the transaction and has it authorised.\n"
        "For XMSS this uses one of the key's 16 management leaves the first time it is called with a given\n"
        "masternode and start height; repeating the call returns the same registration.\n",
        {
            {"proTxHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The masternode"},
            {"keyId", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The key, as listed by \"pqcl listkeys\""},
            {"start_height", RPCArg::Type::NUM,
             RPCArg::DefaultHint{"for XMSS the height the key is bound to, else the next block; 0 for ML-DSA"},
             "XMSS only: the block height bound to the key's first attestation leaf"},
        },
        RPCResult{RPCResult::Type::OBJ,
                  "",
                  "",
                  {
                      {RPCResult::Type::STR_HEX, "registration", "The serialized registration"},
                      {RPCResult::Type::STR_HEX, "keyId", "Hash identifying the public key"},
                      {RPCResult::Type::NUM, "startHeight", "First height the key attests"},
                      {RPCResult::Type::NUM, "lastHeight", /*optional=*/true, "Last height an XMSS key can attest"},
                  }},
        RPCExamples{HelpExampleCli("pqcl", "registration \"proTxHash\" \"keyId\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            const ChainstateManager& chainman{EnsureChainman(node)};
            pqattest::Registration registration;
            registration.proTxHash = ParseHashV(request.params[0], "proTxHash");
            const auto key{EnsureKey(node, request.params[1])};
            const bool is_xmss{key->GetScheme() == pqattest::Scheme::XMSS};
            int start_height{0};
            if (!request.params[2].isNull()) {
                start_height = request.params[2].getInt<int>();
                if (start_height < 0 || (!is_xmss && start_height != 0)) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER,
                                       "start_height must be 0 for a stateless scheme and not negative otherwise");
                }
            }
            // Before anything is written: a journal that does not know what the chain knows about
            // this key is not trusted, and a key the chain knows is not registered again.
            if (CheckJournalAgainstChain(node, *key)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   "This key has been registered on this chain before. A key is registered once: "
                                   "generate a new key.");
            }
            if (request.params[2].isNull() && is_xmss) {
                if (const auto bound{key->BoundStartHeight()}) {
                    start_height = *bound;
                } else {
                    const CBlockIndex* const tip{ActiveTip(node)};
                    start_height = tip ? tip->nHeight + 1 : 0;
                }
            }
            // The start height says which block height each leaf stands for. Asked again, the key
            // gives the same registration and spends no further management leaf.
            if (is_xmss && key->BindStartHeight(start_height) != pqattest::SignError::OK) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   strprintf("this key is bound to start height %d; generate a new key for another one",
                                             key->BoundStartHeight().value_or(-1)));
            }
            registration.key = pqattest::CAttestationKey{static_cast<uint8_t>(key->GetScheme()), start_height,
                                                         key->PubKey()};
            const uint256 pop_hash{pqattest::PopHash(pqattest::ChainId(chainman.GetConsensus()), registration.proTxHash,
                                                     registration.key)};
            if (const auto error{key->SignManagement(pop_hash, registration.vchPopSig)}; error != pqattest::SignError::OK) {
                throw JSONRPCError(RPC_MISC_ERROR,
                                   "Cannot sign the proof of possession: " + pqattest::SignErrorString(error));
            }
            UniValue ret{UniValue::VOBJ};
            ret.pushKV("registration", EncodeHex(registration));
            ret.pushKV("keyId", registration.key.GetId().ToString());
            ret.pushKV("startHeight", registration.key.StartHeight());
            if (registration.key.XmssHeight()) ret.pushKV("lastHeight", registration.key.LastHeight());
            return ret;
        },
    };
}

RPCHelpMan pqcl_authorize()
{
    return RPCHelpMan{
        "pqcl authorize",
        "Signs the replacement of a masternode's registered attestation key with the key it replaces, which\n"
        "must be in this node's keystore. This is how a key is rotated once registration by operator key\n"
        "is frozen. Pass the result to \"protx pqcl_register\" in place of the operator key.\n"
        "For XMSS this uses a management leaf of the replaced key.\n"
        "The authorisation is good until a block height and for nothing else than this replacement; whoever\n"
        "holds it can pay for the transaction.\n",
        {
            {"registration", RPCArg::Type::STR_HEX, RPCArg::Optional::NO,
             "The registration of the new key, from \"pqcl registration\""},
            {"expiry_height", RPCArg::Type::NUM, RPCArg::DefaultHint{"576 blocks above the tip"},
             "Last block height the authorisation is good for"},
        },
        RPCResult{RPCResult::Type::STR_HEX, "", "The authorisation"},
        RPCExamples{HelpExampleCli("pqcl", "authorize \"registration\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            const ChainstateManager& chainman{EnsureChainman(node)};
            const auto registration{DecodeHex<pqattest::Registration>(request.params[0].get_str())};
            if (!registration) throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "registration does not decode");
            const auto dmn{TipList(node).GetListedMN(registration->proTxHash)};
            if (!dmn) throw JSONRPCError(RPC_INVALID_PARAMETER, "masternode not found");
            const auto* current{dmn->pdmnState->attKeys.Get(registration->key.SchemeByte())};
            if (current == nullptr)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "the masternode has no key of this scheme to replace");
            const auto key{EnsureKeyStore(node).Get(current->GetId())};
            if (!key)
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "the key to be replaced is not in this node's keystore");
            (void)CheckJournalAgainstChain(node, *key);
            pqattest::Authorization authorization;
            authorization.authType = CProUpAttTx::AUTH_ATTESTATION_KEY;
            authorization.expiryHeight = ParseAuthExpiry(node, request.params[1]);
            const uint256 rotate_hash{pqattest::RotateHash(pqattest::ChainId(chainman.GetConsensus()),
                                                           registration->proTxHash, current->GetId(), registration->key,
                                                           authorization.expiryHeight)};
            if (const auto error{key->SignManagement(rotate_hash, authorization.vchSig)}; error != pqattest::SignError::OK) {
                throw JSONRPCError(RPC_MISC_ERROR, "Cannot sign the authorisation: " + pqattest::SignErrorString(error));
            }
            return EncodeHex(authorization);
        },
    };
}

RPCHelpMan pqcl_exit()
{
    return RPCHelpMan{
        "pqcl exit",
        "Signs, with a registered attestation key of this node, that the key leaves its masternode's slot.\n"
        "From the freeze on the slot stays empty for good and the masternode is no longer selected for\n"
        "attestation quorums of that scheme. Pass both results to \"protx pqcl_register\".\n"
        "For XMSS this uses a management leaf of the key.\n",
        {
            {"proTxHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The masternode"},
            {"keyId", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The key, as listed by \"pqcl listkeys\""},
            {"expiry_height", RPCArg::Type::NUM, RPCArg::DefaultHint{"576 blocks above the tip"},
             "Last block height the authorisation is good for"},
        },
        RPCResult{RPCResult::Type::OBJ,
                  "",
                  "",
                  {
                      {RPCResult::Type::STR_HEX, "registration", "The key that leaves, in the form of a registration"},
                      {RPCResult::Type::STR_HEX, "authorization", "The authorisation"},
                  }},
        RPCExamples{HelpExampleCli("pqcl", "exit \"proTxHash\" \"keyId\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            const ChainstateManager& chainman{EnsureChainman(node)};
            pqattest::Registration registration;
            registration.proTxHash = ParseHashV(request.params[0], "proTxHash");
            const auto key{EnsureKey(node, request.params[1])};
            const auto dmn{TipList(node).GetListedMN(registration.proTxHash)};
            if (!dmn) throw JSONRPCError(RPC_INVALID_PARAMETER, "masternode not found");
            const auto* current{dmn->pdmnState->attKeys.Get(static_cast<uint8_t>(key->GetScheme()))};
            if (current == nullptr || current->GetId() != key->GetId()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "the key is not registered for this masternode");
            }
            (void)CheckJournalAgainstChain(node, *key);
            registration.key = *current;
            pqattest::Authorization authorization;
            authorization.authType = CProUpAttTx::AUTH_EXIT;
            authorization.expiryHeight = ParseAuthExpiry(node, request.params[2]);
            const uint256 exit_hash{pqattest::ExitHash(pqattest::ChainId(chainman.GetConsensus()), registration.proTxHash,
                                                       current->GetId(), authorization.expiryHeight)};
            if (const auto error{key->SignManagement(exit_hash, authorization.vchSig)}; error != pqattest::SignError::OK) {
                throw JSONRPCError(RPC_MISC_ERROR, "Cannot sign the authorisation: " + pqattest::SignErrorString(error));
            }
            UniValue ret{UniValue::VOBJ};
            ret.pushKV("registration", EncodeHex(registration));
            ret.pushKV("authorization", EncodeHex(authorization));
            return ret;
        },
    };
}

RPCHelpMan pqcl_quorum()
{
    return RPCHelpMan{
        "pqcl quorum",
        "Returns the attestation quorum of a block height on the active chain: the cycle it belongs to, the\n"
        "block its members were drawn from, and the members in signer-bitmap order with their keys.\n",
        {
            {"height", RPCArg::Type::NUM, RPCArg::DefaultHint{"tip height"},
             "A block height; up to eight blocks above the tip once a cycle's work block exists"},
            {"llmqType", RPCArg::Type::NUM, RPCArg::DefaultHint{"the ChainLock attestation quorum"},
             "Attestation quorum type"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "The quorum, as \"quorum info\" returns it", {}, /*skip_type_check=*/true},
        RPCExamples{HelpExampleCli("pqcl", "quorum")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            const ChainstateManager& chainman{EnsureChainman(node)};
            const CBlockIndex* const tip{ActiveTip(node)};
            if (tip == nullptr) throw JSONRPCError(RPC_MISC_ERROR, "no chain");
            const int height{request.params[0].isNull() ? tip->nHeight : request.params[0].getInt<int>()};
            const Consensus::PQCLParams& pqcl{chainman.GetConsensus().pqcl};
            const Consensus::PQQuorumParams* params{&pqcl.chainlocks};
            if (!request.params[1].isNull()) {
                params = pqcl.GetQuorum(static_cast<Consensus::LLMQType>(request.params[1].getInt<uint8_t>()));
                if (params == nullptr)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "not an attestation quorum type of this chain");
            }
            if (!pqattest::GetStages(tip, chainman).Active(height)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "pqcl is not active at this height");
            }
            const auto quorum{EnsureManager(node).GetQuorum(*params, tip, height)};
            if (!quorum) throw JSONRPCError(RPC_INVALID_PARAMETER, "no quorum can be computed for this height");
            const CBlockIndex* const cycle_block{
                quorum->cycleHeight <= tip->nHeight ? tip->GetAncestor(quorum->cycleHeight) : nullptr};
            return QuorumToJson(*quorum, cycle_block);
        },
    };
}

UniValue CertToJson(const pqattest::CChainLockCert& cert, bool with_hex)
{
    UniValue obj{cert.ToJson()};
    if (with_hex) obj.pushKV("hex", EncodeHex(cert));
    return obj;
}

RPCHelpMan pqcl_getcert()
{
    return RPCHelpMan{
        "pqcl getcert",
        "Returns a ChainLock certificate: the best one, or the one stored for a height.\n",
        {
            {"height", RPCArg::Type::NUM, RPCArg::DefaultHint{"the best certificate"}, "Block height"},
        },
        RPCResult{RPCResult::Type::OBJ,
                  "",
                  "",
                  {
                      {RPCResult::Type::NUM, "version", "Certificate version"},
                      {RPCResult::Type::STR, "scheme", "Signature scheme"},
                      {RPCResult::Type::NUM, "schemeId", "Scheme byte"},
                      {RPCResult::Type::NUM, "height", "Height of the certified block"},
                      {RPCResult::Type::STR_HEX, "blockHash", "Hash of the certified block"},
                      {RPCResult::Type::STR, "signers", "One character per quorum member, 1 for each that signed"},
                      {RPCResult::Type::NUM, "signerCount", "Number of signatures"},
                      {RPCResult::Type::STR_HEX, "hash", "Hash of the certificate"},
                      {RPCResult::Type::NUM, "size", "Serialized size in bytes"},
                      {RPCResult::Type::STR_HEX, "hex", "The serialized certificate"},
                  }},
        RPCExamples{HelpExampleCli("pqcl", "getcert")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            pqattest::Manager& manager{EnsureManager(node)};
            const auto cert{request.params[0].isNull() ? manager.GetBestCertificate()
                                                       : manager.GetCertificateForHeight(request.params[0].getInt<int>())};
            if (!cert) throw JSONRPCError(RPC_MISC_ERROR, "No certificate found");
            return CertToJson(*cert, /*with_hex=*/true);
        },
    };
}

pqattest::CChainLockCert ParseCert(const UniValue& param)
{
    auto cert{DecodeHex<pqattest::CChainLockCert>(param.get_str())};
    if (!cert) throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "certificate does not decode");
    return *cert;
}

RPCHelpMan pqcl_verifycert()
{
    return RPCHelpMan{
        "pqcl verifycert",
        "Verifies a ChainLock certificate against the quorum of its block without storing it.\n",
        {
            {"cert", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The serialized certificate"},
        },
        RPCResult{RPCResult::Type::OBJ,
                  "",
                  "",
                  {
                      {RPCResult::Type::BOOL, "valid", "Whether every signature verifies and the threshold is met"},
                      {RPCResult::Type::STR, "error", /*optional=*/true, "Why not"},
                  }},
        RPCExamples{HelpExampleCli("pqcl", "verifycert \"hex\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            std::string error;
            const bool valid{EnsureManager(node).VerifyCertificate(ParseCert(request.params[0]), error)};
            UniValue ret{UniValue::VOBJ};
            ret.pushKV("valid", valid);
            if (!valid) ret.pushKV("error", error);
            return ret;
        },
    };
}

RPCHelpMan pqcl_submitcert()
{
    return RPCHelpMan{
        "pqcl submitcert",
        "Submits a ChainLock certificate as if a peer had sent it. If it is valid and above the best\n"
        "certificate it is stored, relayed and, where certificates are enforced, becomes the ChainLock.\n",
        {
            {"cert", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The serialized certificate"},
        },
        RPCResult{RPCResult::Type::OBJ,
                  "",
                  "",
                  {
                      {RPCResult::Type::BOOL, "accepted", "Whether the certificate became the best certificate"},
                      {RPCResult::Type::STR, "reason", /*optional=*/true, "Why not"},
                  }},
        RPCExamples{HelpExampleCli("pqcl", "submitcert \"hex\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            std::string reason;
            auto result{EnsureManager(node).ProcessCertificate(/*from=*/-1, ParseCert(request.params[0]), &reason)};
            const bool accepted{!result.m_inventory.empty()};
            EnsurePeerman(node).PostProcessMessage(std::move(result));
            UniValue ret{UniValue::VOBJ};
            ret.pushKV("accepted", accepted);
            if (!accepted) ret.pushKV("reason", reason);
            return ret;
        },
    };
}

RPCHelpMan pqcl_sign()
{
    return RPCHelpMan{
        "pqcl sign",
        "Signs a request with one of this node's attestation keys: the hash of the network, a domain name\n"
        "chosen by the caller, a request id and a message hash. This is the attestation-key counterpart of\n"
        "\"quorum platformsign\": one signature by one masternode, with no quorum key share behind it.\n"
        "No domain can produce a ChainLock attestation or a key-management signature.\n"
        "Only stateless schemes (mldsa65) can sign here: an XMSS key has one leaf per block height and none\n"
        "for anything else.\n",
        {
            {"domain", RPCArg::Type::STR, RPCArg::Optional::NO, "What the signature is for, for example \"platform/vote\""},
            {"requestId", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Request id"},
            {"msgHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Message hash"},
            {"keyId", RPCArg::Type::STR_HEX, RPCArg::DefaultHint{"this node's only stateless key"}, "The key to sign with"},
        },
        RPCResult{RPCResult::Type::OBJ,
                  "",
                  "",
                  {
                      {RPCResult::Type::STR_HEX, "keyId", "The key that signed"},
                      {RPCResult::Type::STR, "scheme", "Its scheme"},
                      {RPCResult::Type::STR_HEX, "signHash", "The hash that was signed"},
                      {RPCResult::Type::STR_HEX, "signature", "The signature"},
                  }},
        RPCExamples{HelpExampleCli("pqcl", "sign \"platform/vote\" \"requestId\" \"msgHash\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            const std::string domain{request.params[0].get_str()};
            if (domain.empty() || domain.size() > 64)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "domain must be 1 to 64 characters");
            const uint256 request_id{ParseHashV(request.params[1], "requestId")};
            const uint256 msg_hash{ParseHashV(request.params[2], "msgHash")};
            std::shared_ptr<pqattest::SigningKey> key;
            if (!request.params[3].isNull()) {
                key = EnsureKey(node, request.params[3]);
            } else {
                for (const auto& candidate : EnsureKeyStore(node).All()) {
                    if (candidate->GetScheme() != pqattest::Scheme::MLDSA65) continue;
                    if (key)
                        throw JSONRPCError(RPC_INVALID_PARAMETER,
                                           "several stateless keys in the keystore: name one with keyId");
                    key = candidate;
                }
                if (!key)
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
                                       "no stateless attestation key in this node's keystore");
            }
            const uint256 sign_hash{pqattest::DomainSignHash(pqattest::ChainId(EnsureChainman(node).GetConsensus()),
                                                             domain, request_id, msg_hash)};
            std::vector<uint8_t> sig;
            if (const auto error{key->SignDomain(sign_hash, sig)}; error != pqattest::SignError::OK) {
                throw JSONRPCError(RPC_MISC_ERROR, "Cannot sign: " + pqattest::SignErrorString(error));
            }
            UniValue ret{UniValue::VOBJ};
            ret.pushKV("keyId", key->GetId().ToString());
            ret.pushKV("scheme", std::string{pqattest::SchemeName(key->GetScheme())});
            ret.pushKV("signHash", sign_hash.ToString());
            ret.pushKV("signature", HexStr(sig));
            return ret;
        },
    };
}

RPCHelpMan pqcl_verifysig()
{
    return RPCHelpMan{
        "pqcl verifysig",
        "Verifies a \"pqcl sign\" signature against the stateless attestation key a masternode has registered at the "
        "tip.\n",
        {
            {"proTxHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The masternode"},
            {"domain", RPCArg::Type::STR, RPCArg::Optional::NO, "The domain that was signed for"},
            {"requestId", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Request id"},
            {"msgHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Message hash"},
            {"signature", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The signature"},
        },
        RPCResult{RPCResult::Type::BOOL, "", "Whether the signature is valid"},
        RPCExamples{HelpExampleCli("pqcl", "verifysig \"proTxHash\" \"platform/vote\" \"requestId\" \"msgHash\" "
                                           "\"signature\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeContext& node{EnsureAnyNodeContext(request.context)};
            const auto dmn{TipList(node).GetMN(ParseHashV(request.params[0], "proTxHash"))};
            if (!dmn) throw JSONRPCError(RPC_INVALID_PARAMETER, "masternode not found");
            const auto* key{dmn->pdmnState->attKeys.Get(static_cast<uint8_t>(pqattest::Scheme::MLDSA65))};
            if (key == nullptr) return false;
            const uint256 sign_hash{pqattest::DomainSignHash(pqattest::ChainId(EnsureChainman(node).GetConsensus()),
                                                             request.params[1].get_str(),
                                                             ParseHashV(request.params[2], "requestId"),
                                                             ParseHashV(request.params[3], "msgHash"))};
            return pqattest::VerifyDomainSignature(*key, sign_hash, ParseHexV(request.params[4], "signature"));
        },
    };
}

/** The certificate named by `proof_hex` (serialized, or by hash from this node's store) for the block, if it is one. */
std::optional<pqattest::CChainLockCert> ResolveProof(const NodeContext& node, const uint256& block_hash, int height,
                                                     const std::string& proof_hex, bool& is_proof)
{
    is_proof = false;
    // A BLS signature is 96 bytes; anything else in its place is a certificate or the hash of one.
    if (!IsHex(proof_hex) || proof_hex.size() == 2 * CBLSSignature::SerSize) return std::nullopt;
    is_proof = true;
    if (proof_hex.size() == 2 * uint256::size()) {
        const uint256 proof_hash{uint256S(proof_hex)};
        pqattest::Manager& manager{EnsureManager(node)};
        auto cert{manager.GetCertificate(proof_hash)};
        if (!cert && height >= 0) cert = manager.GetCertificateForBlock(height, block_hash);
        if (!cert || cert->GetHash() != proof_hash) return std::nullopt;
        return *cert;
    }
    return DecodeHex<pqattest::CChainLockCert>(proof_hex);
}

const CRPCCommand COMMANDS[]{
    {"evo", &pqcl_help},         {"evo", &pqcl_status},     {"evo", &pqcl_keygen},     {"evo", &pqcl_listkeys},
    {"evo", &pqcl_registration}, {"evo", &pqcl_authorize},  {"evo", &pqcl_exit},       {"evo", &pqcl_quorum},
    {"evo", &pqcl_getcert},      {"evo", &pqcl_verifycert}, {"evo", &pqcl_submitcert}, {"evo", &pqcl_sign},
    {"evo", &pqcl_verifysig},
};

} // namespace

namespace pqattest {

std::vector<RPCResult> ChainLockProofHelp()
{
    return {
        {RPCResult::Type::STR, "scheme", /*optional=*/true,
         "Only when the ChainLock is a certificate of masternode attestations: its signature scheme. \"signature\" is "
         "then all zero"},
        {RPCResult::Type::NUM, "schemeId", /*optional=*/true, "Scheme byte of the certificate"},
        {RPCResult::Type::STR_HEX, "proof_hash", /*optional=*/true, "Hash of the certificate"},
        {RPCResult::Type::STR_HEX, "proof", /*optional=*/true,
         "The serialized certificate; verifychainlock and submitchainlock accept it or its hash in place of a "
         "signature"},
    };
}

void AddChainLockProofFields(const NodeContext& node, const chainlock::ChainLockSig& lock, UniValue& result)
{
    if (lock.getSig().IsValid() || !node.pqcl_manager) return;
    const auto cert{node.pqcl_manager->GetCertificateForBlock(lock.getHeight(), lock.getBlockHash())};
    if (!cert) return;
    result.pushKV("scheme", SchemeString(cert->scheme));
    result.pushKV("schemeId", cert->scheme);
    result.pushKV("proof_hash", cert->GetHash().ToString());
    result.pushKV("proof", EncodeHex(*cert));
}

std::optional<bool> VerifyChainLockProof(const NodeContext& node, const uint256& block_hash, int height,
                                         const std::string& proof_hex)
{
    bool is_proof{false};
    const auto cert{ResolveProof(node, block_hash, height, proof_hex, is_proof)};
    if (!is_proof) return std::nullopt;
    if (!cert || cert->blockHash != block_hash || (height >= 0 && cert->nHeight != height)) return false;
    std::string error;
    return EnsureManager(node).VerifyCertificate(*cert, error);
}

std::optional<int> SubmitChainLockProof(const NodeContext& node, const uint256& block_hash, int height,
                                        const std::string& proof_hex)
{
    bool is_proof{false};
    const auto cert{ResolveProof(node, block_hash, height, proof_hex, is_proof)};
    if (!is_proof) return std::nullopt;
    if (!cert || cert->blockHash != block_hash || cert->nHeight != height) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "invalid certificate");
    }
    pqattest::Manager& manager{EnsureManager(node)};
    const auto best{manager.GetBestCertificate()};
    if (!best || cert->nHeight > best->nHeight) {
        std::string reason;
        auto result{manager.ProcessCertificate(/*from=*/-1, *cert, &reason)};
        if (result.m_inventory.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "invalid certificate: " + reason);
        EnsurePeerman(node).PostProcessMessage(std::move(result));
    }
    CHECK_NONFATAL(node.chainlocks);
    return node.chainlocks->GetBestChainLock().getHeight();
}

bool PushFixedActivation(const CBlockIndex* blockindex, const Consensus::Params& params, UniValue& softforks)
{
    const int height{params.pqcl.activationHeight};
    if (height == Consensus::PQCLParams::NEVER) return false;
    UniValue rv{UniValue::VOBJ};
    rv.pushKV("type", "buried");
    // As for buried deployments: active from when the chain height is one below the activation height
    rv.pushKV("active", blockindex != nullptr && blockindex->nHeight + 1 >= height);
    rv.pushKV("height", height);
    softforks.pushKV("pqcl", rv);
    return true;
}

bool IsAttestationQuorumType(Consensus::LLMQType type)
{
    return Params().GetConsensus().pqcl.GetQuorum(type) != nullptr;
}

UniValue AttestationQuorumInfo(const NodeContext& node, Consensus::LLMQType type, const uint256& quorum_hash)
{
    const ChainstateManager& chainman{EnsureChainman(node)};
    const Consensus::PQQuorumParams* const params{chainman.GetConsensus().pqcl.GetQuorum(type)};
    CHECK_NONFATAL(params != nullptr);
    const CBlockIndex* const cycle_block{WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(quorum_hash))};
    if (cycle_block == nullptr || cycle_block->nHeight % params->cycleLength != 0 ||
        !pqattest::GetStages(cycle_block->pprev, chainman).Active(cycle_block->nHeight)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "quorum not found");
    }
    const auto quorum{EnsureManager(node).GetQuorum(*params, cycle_block, cycle_block->nHeight)};
    if (!quorum || !quorum->IsValid()) throw JSONRPCError(RPC_INVALID_PARAMETER, "quorum not found");
    UniValue ret{QuorumToJson(*quorum, cycle_block)};
    ret.pushKV("minedBlock", cycle_block->GetBlockHash().ToString());
    return ret;
}

void AppendAttestationQuorums(const NodeContext& node, const CBlockIndex* pindex, UniValue& result)
{
    if (pindex == nullptr || !node.pqcl_manager) return;
    const ChainstateManager& chainman{EnsureChainman(node)};
    const pqattest::Stages stages{pqattest::GetStages(pindex->pprev, chainman)};
    if (!stages.Active(pindex->nHeight)) return;
    const Consensus::PQCLParams& pqcl{chainman.GetConsensus().pqcl};
    for (const Consensus::PQQuorumParams* params : {&pqcl.chainlocks, &pqcl.platform}) {
        UniValue list{UniValue::VARR};
        int cycle_height{pqattest::CycleHeight(*params, pindex->nHeight)};
        for (int i = 0; i < params->activeCount && cycle_height >= 0 && stages.Active(cycle_height);
             ++i, cycle_height -= params->cycleLength) {
            const auto quorum{node.pqcl_manager->GetQuorum(*params, pindex, cycle_height)};
            if (!quorum || !quorum->IsValid()) continue;
            const CBlockIndex* const cycle_block{pindex->GetAncestor(cycle_height)};
            UniValue details{UniValue::VOBJ};
            details.pushKV("creationHeight", cycle_height);
            details.pushKV("minedBlockHash", cycle_block->GetBlockHash().ToString());
            details.pushKV("numValidMembers", static_cast<uint64_t>(quorum->members.size()));
            details.pushKV("healthRatio", "1.00");
            UniValue entry{UniValue::VOBJ};
            entry.pushKV(cycle_block->GetBlockHash().ToString(), details);
            list.push_back(entry);
        }
        result.pushKV(std::string{params->name}, list);
    }
}

} // namespace pqattest

void RegisterPQCLRPCCommands(CRPCTable& t)
{
    for (const auto& command : COMMANDS) {
        t.appendCommand(command.name, &command);
    }
}

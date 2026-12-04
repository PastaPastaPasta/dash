// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/util/setup_common.h>

#include <bls/bls_worker.h>
#include <chain.h>
#include <chainparams.h>
#include <common/args.h>
#include <consensus/params.h>
#include <deploymentinfo.h>
#include <evo/deterministicmns.h>
#include <evo/dmnstate.h>
#include <evo/providertx.h>
#include <evo/specialtx.h>
#include <llmq/commitment.h>
#include <llmq/p384_stage.h>
#include <llmq/params.h>
#include <llmq/quorums.h>
#include <streams.h>
#include <tvrf/opkey.h>
#include <tvrf/tvrf.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

#include <memory>
#include <string>
#include <vector>

using Consensus::LLMQType;

namespace {
std::unique_ptr<const CChainParams> ParamsFor(ChainType chain, const std::vector<std::pair<std::string, std::string>>& extra = {})
{
    ArgsManager args;
    if (chain == ChainType::DEVNET) args.ForceSetArg("-devnet", "p384");
    for (const auto& [name, value] : extra) args.ForceSetArg(name, value);
    return CreateChainParams(args, chain);
}

const Consensus::LLMQParams& LLMQ(const CChainParams& params, LLMQType type)
{
    const auto& llmqs{params.GetConsensus().llmqs};
    const auto it{std::ranges::find_if(llmqs, [type](const auto& llmq) { return llmq.type == type; })};
    BOOST_REQUIRE(it != llmqs.end());
    return *it;
}

template <typename T>
std::vector<uint8_t> Ser(const T& obj)
{
    DataStream ss{};
    ss << obj;
    return {UCharCast(ss.data()), UCharCast(ss.data()) + ss.size()};
}

tvrf::OperatorPubKey RandomKey() { return tvrf::OperatorPubKey{p384::Point::MulGen(tvrf::RandomScalar())}; }
} // namespace

//! A chain on which the P-384 deployment can activate: elsewhere its quorum types and wire forms do not exist
struct P384TestingSetup : public BasicTestingSetup {
    P384TestingSetup() : BasicTestingSetup{ChainType::REGTEST, {"-vbparams=p384tvrf:0:999999999999"}} {}
};

BOOST_FIXTURE_TEST_SUITE(llmq_p384_tests, P384TestingSetup)

// Every network has the deployment on bit 16, never active unless a devnet or regtest is told otherwise.
BOOST_AUTO_TEST_CASE(deployment_is_dormant_by_default)
{
    BOOST_CHECK_EQUAL(VersionBitsDeploymentInfo[Consensus::DEPLOYMENT_P384TVRF].name, "p384tvrf");
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::DEVNET, ChainType::REGTEST}) {
        const auto params{ParamsFor(chain)};
        const auto& deployment{params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_P384TVRF]};
        BOOST_CHECK_EQUAL(deployment.bit, 16);
        BOOST_CHECK_EQUAL(deployment.nStartTime, Consensus::BIP9Deployment::NEVER_ACTIVE);
        BOOST_CHECK(!deployment.useEHF);
        BOOST_CHECK_LT(params->GetConsensus().nP384ExclusiveDelay, 0);
        BOOST_CHECK_EQUAL(params->GetConsensus().nP384ActivationHeight, 0);
        BOOST_CHECK_GE(params->GetConsensus().nP384DkgDelay, 0);
        BOOST_CHECK_GE(params->GetConsensus().nP384SigningDelay, params->GetConsensus().nP384DkgDelay);
        for (int i{0}; i < Consensus::MAX_VERSION_BITS_DEPLOYMENTS; ++i) {
            if (i != Consensus::DEPLOYMENT_P384TVRF) BOOST_CHECK_NE(params->GetConsensus().vDeployments[i].bit, 16);
        }
    }

    const auto devnet{ParamsFor(ChainType::DEVNET, {{"-p384tvrfactivation", "500"}, {"-p384tvrfdelays", "10:20:30"}})};
    // a devnet fixes the height; its version bits stay out of it
    BOOST_CHECK_EQUAL(devnet->GetConsensus().nP384ActivationHeight, 500);
    BOOST_CHECK_EQUAL(devnet->GetConsensus().vDeployments[Consensus::DEPLOYMENT_P384TVRF].nStartTime,
                      Consensus::BIP9Deployment::NEVER_ACTIVE);
    BOOST_CHECK_THROW(ParamsFor(ChainType::DEVNET, {{"-p384tvrfactivation", "0"}}), std::runtime_error);
    BOOST_CHECK_EQUAL(devnet->GetConsensus().nP384DkgDelay, 10);
    BOOST_CHECK_EQUAL(devnet->GetConsensus().nP384SigningDelay, 20);
    BOOST_CHECK_EQUAL(devnet->GetConsensus().nP384ExclusiveDelay, 30);

    const auto regtest{ParamsFor(ChainType::REGTEST, {{"-p384tvrfdelays", "0:0:-1"}})};
    BOOST_CHECK_EQUAL(regtest->GetConsensus().nP384SigningDelay, 0);
    BOOST_CHECK_EQUAL(regtest->GetConsensus().nP384ExclusiveDelay, -1);

    for (const std::string bad : {"1:2", "1:2:3:4", "a:2:3", "-1:2:3", "5:4:6", "1:5:4", ""}) {
        BOOST_CHECK_THROW(ParamsFor(ChainType::REGTEST, {{"-p384tvrfdelays", bad}}), std::runtime_error);
    }
    BOOST_CHECK_THROW(ParamsFor(ChainType::DEVNET, {{"-p384tvrfactivation", "-5"}}), std::runtime_error);
}

// Each role gets a P-384 quorum type with the shape of the BLS type that holds the role on that network.
BOOST_AUTO_TEST_CASE(p384_quorum_types_mirror_their_roles)
{
    for (const LLMQType type : {LLMQType::LLMQ_P384_CHAINLOCKS, LLMQType::LLMQ_P384_INSTANTSEND,
                                LLMQType::LLMQ_P384_PLATFORM, LLMQType::LLMQ_P384_MNHF}) {
        BOOST_CHECK(Consensus::IsLLMQTypeP384(type));
    }
    for (const LLMQType type : {LLMQType::LLMQ_50_60, LLMQType::LLMQ_400_60, LLMQType::LLMQ_TEST, LLMQType::LLMQ_DEVNET_PLATFORM,
                                LLMQType::LLMQ_NONE, static_cast<LLMQType>(119), static_cast<LLMQType>(124)}) {
        BOOST_CHECK(!Consensus::IsLLMQTypeP384(type));
    }

    // Where the deployment cannot activate, its quorum types do not exist
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::DEVNET, ChainType::REGTEST}) {
        const auto params{ParamsFor(chain)};
        const auto& consensus{params->GetConsensus()};
        for (const auto type : {consensus.llmqTypeChainLocksP384, consensus.llmqTypeInstantSendP384,
                                consensus.llmqTypePlatformP384, consensus.llmqTypeMnhfP384}) {
            BOOST_CHECK(type == LLMQType::LLMQ_NONE);
        }
        BOOST_CHECK(std::ranges::none_of(consensus.llmqs, [](const auto& llmq) { return Consensus::IsLLMQTypeP384(llmq.type); }));
        BOOST_CHECK(!llmq::IsP384DeploymentPossible(consensus));
    }

    const std::pair<std::string, std::string> devnet_activation{"-p384tvrfactivation", "500"};
    const std::unique_ptr<const CChainParams> possible[]{
        ParamsFor(ChainType::DEVNET, {devnet_activation}),
        ParamsFor(ChainType::REGTEST, {{"-vbparams", "p384tvrf:0:999999999999"}}),
        // the shapes of mainnet
        ParamsFor(ChainType::DEVNET, {devnet_activation, {"-llmqchainlocks", "llmq_400_60"}, {"-llmqmnhf", "llmq_400_85"},
                                      {"-llmqinstantsenddip0024", "llmq_60_75"}, {"-llmqplatform", "llmq_100_67"}}),
    };
    for (const auto& params : possible) {
        const auto& consensus{params->GetConsensus()};
        BOOST_CHECK(llmq::IsP384DeploymentPossible(consensus));
        BOOST_CHECK_MESSAGE(consensus.llmqTypeChainLocksP384 == LLMQType::LLMQ_P384_CHAINLOCKS, params->GetChainTypeString());
        BOOST_CHECK(consensus.llmqTypeInstantSendP384 == LLMQType::LLMQ_P384_INSTANTSEND);
        BOOST_CHECK(consensus.llmqTypePlatformP384 == LLMQType::LLMQ_P384_PLATFORM);

        const std::pair<LLMQType, LLMQType> twins[]{
            {consensus.llmqTypeChainLocks, consensus.llmqTypeChainLocksP384},
            {consensus.llmqTypeDIP0024InstantSend, consensus.llmqTypeInstantSendP384},
            {consensus.llmqTypePlatform, consensus.llmqTypePlatformP384},
            {consensus.llmqTypeMnhf, consensus.llmqTypeMnhfP384},
        };
        for (const auto& [bls_type, p384_type] : twins) {
            const auto& bls{LLMQ(*params, bls_type)};
            const auto& p384{LLMQ(*params, p384_type)};
            BOOST_CHECK(p384.type == p384_type);
            BOOST_CHECK(bls.name != p384.name);
            BOOST_CHECK_EQUAL(p384.name.substr(0, 10), "llmq_p384_");
            BOOST_CHECK_EQUAL(p384.useRotation, bls.useRotation);
            BOOST_CHECK_EQUAL(p384.size, bls.size);
            BOOST_CHECK_EQUAL(p384.minSize, bls.minSize);
            BOOST_CHECK_EQUAL(p384.threshold, bls.threshold);
            BOOST_CHECK_EQUAL(p384.dkgInterval, bls.dkgInterval);
            BOOST_CHECK_EQUAL(p384.dkgPhaseBlocks, bls.dkgPhaseBlocks);
            BOOST_CHECK_EQUAL(p384.dkgMiningWindowStart, bls.dkgMiningWindowStart);
            BOOST_CHECK_EQUAL(p384.dkgMiningWindowEnd, bls.dkgMiningWindowEnd);
            BOOST_CHECK_EQUAL(p384.dkgBadVotesThreshold, bls.dkgBadVotesThreshold);
            BOOST_CHECK_EQUAL(p384.signingActiveQuorumCount, bls.signingActiveQuorumCount);
            BOOST_CHECK_EQUAL(p384.keepOldConnections, bls.keepOldConnections);
            BOOST_CHECK_EQUAL(p384.keepOldKeys, bls.keepOldKeys);
            BOOST_CHECK_EQUAL(p384.recoveryMembers, bls.recoveryMembers);
            BOOST_CHECK(llmq::GetBLSTwin(p384_type, consensus) == bls_type);
            BOOST_CHECK_LE(static_cast<size_t>(p384.size), tvrf::MAX_MEMBERS);
        }
        // EHF signals share the ChainLocks quorums where the BLS types do, and only then.
        BOOST_CHECK_EQUAL(consensus.llmqTypeMnhfP384 == consensus.llmqTypeChainLocksP384,
                          consensus.llmqTypeMnhf == consensus.llmqTypeChainLocks);
        BOOST_CHECK(llmq::GetBLSTwin(LLMQType::LLMQ_400_60, consensus) == LLMQType::LLMQ_NONE);
    }
    const auto& mainnet_shapes{*possible[2]};
    BOOST_CHECK(mainnet_shapes.GetConsensus().llmqTypeMnhfP384 == LLMQType::LLMQ_P384_MNHF);
    BOOST_CHECK_EQUAL(LLMQ(mainnet_shapes, LLMQType::LLMQ_P384_CHAINLOCKS).size, 400);
    BOOST_CHECK_EQUAL(LLMQ(mainnet_shapes, LLMQType::LLMQ_P384_CHAINLOCKS).threshold, 240);
    BOOST_CHECK_EQUAL(LLMQ(mainnet_shapes, LLMQType::LLMQ_P384_INSTANTSEND).size, 60);
    BOOST_CHECK(LLMQ(mainnet_shapes, LLMQType::LLMQ_P384_INSTANTSEND).useRotation);
    BOOST_CHECK_EQUAL(LLMQ(mainnet_shapes, LLMQType::LLMQ_P384_PLATFORM).size, 100);

    // Size overrides and role choices made at startup carry over to the P-384 types.
    const auto regtest{ParamsFor(ChainType::REGTEST, {{"-vbparams", "p384tvrf:0:999999999999"}, {"-llmqtestparams", "5:3"}})};
    BOOST_CHECK_EQUAL(LLMQ(*regtest, LLMQType::LLMQ_P384_CHAINLOCKS).size, 5);
    BOOST_CHECK_EQUAL(LLMQ(*regtest, LLMQType::LLMQ_P384_CHAINLOCKS).threshold, 3);
    const auto devnet{ParamsFor(ChainType::DEVNET, {devnet_activation, {"-llmqdevnetparams", "9:5"}, {"-llmqchainlocks", "llmq_50_60"}})};
    BOOST_CHECK_EQUAL(LLMQ(*devnet, LLMQType::LLMQ_P384_CHAINLOCKS).size, 50);
    BOOST_CHECK_EQUAL(LLMQ(*devnet, LLMQType::LLMQ_P384_MNHF).size, 9);
    // A P-384 type cannot be chosen for a BLS role.
    BOOST_CHECK_THROW(ParamsFor(ChainType::DEVNET, {devnet_activation, {"-llmqchainlocks", "llmq_p384_chainlocks"}}), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(stages_follow_the_configured_delays)
{
    using llmq::P384Stage;
    Consensus::Params params;
    params.nP384DkgDelay = 10;
    params.nP384SigningDelay = 30;
    params.nP384ExclusiveDelay = 50;
    constexpr int ACTIVATION{1000};
    // The exclusive stage starts where the chain decided it (here: at 1074), never at a height alone
    const std::pair<int, P384Stage> cases[]{
        {0, P384Stage::INACTIVE},   {999, P384Stage::INACTIVE},   {1000, P384Stage::KEYS},
        {1009, P384Stage::KEYS},    {1010, P384Stage::DKG},       {1029, P384Stage::DKG},
        {1030, P384Stage::SHADOW},  {1050, P384Stage::SHADOW},    {1073, P384Stage::SHADOW},
        {1074, P384Stage::EXCLUSIVE}, {2000000000, P384Stage::EXCLUSIVE},
    };
    for (const auto& [height, stage] : cases) {
        BOOST_CHECK_MESSAGE(llmq::P384StageForHeight(height, ACTIVATION, params, 1074) == stage, "height " << height);
    }

    // Undecided, shadow signing does not end, whatever the delay says.
    BOOST_CHECK(llmq::P384StageForHeight(2000000000, ACTIVATION, params, std::nullopt) == P384Stage::SHADOW);

    // All delays zero: everything up to shadow starts at activation.
    params.nP384DkgDelay = params.nP384SigningDelay = params.nP384ExclusiveDelay = 0;
    BOOST_CHECK(llmq::P384StageForHeight(999, ACTIVATION, params, 1000) == P384Stage::INACTIVE);
    BOOST_CHECK(llmq::P384StageForHeight(1000, ACTIVATION, params, std::nullopt) == P384Stage::SHADOW);
    BOOST_CHECK(llmq::P384StageForHeight(1000, ACTIVATION, params, 1000) == P384Stage::EXCLUSIVE);

    BOOST_CHECK(P384Stage::INACTIVE < P384Stage::KEYS && P384Stage::KEYS < P384Stage::DKG &&
                P384Stage::DKG < P384Stage::SHADOW && P384Stage::SHADOW < P384Stage::EXCLUSIVE);
    BOOST_CHECK_EQUAL(llmq::ToString(P384Stage::SHADOW), "shadow");
}

BOOST_AUTO_TEST_CASE(operator_key_encoding)
{
    const tvrf::OperatorPubKey none;
    BOOST_CHECK(none.IsNull());
    BOOST_CHECK(!none.Get().has_value());
    BOOST_CHECK_EQUAL(Ser(none).size(), p384::POINT_SIZE);

    const p384::Point point{p384::Point::MulGen(tvrf::RandomScalar())};
    const tvrf::OperatorPubKey key{point};
    BOOST_CHECK(!key.IsNull());
    BOOST_REQUIRE(key.Get().has_value());
    BOOST_CHECK(*key.Get() == point);
    BOOST_CHECK(key != none);
    BOOST_CHECK(key == tvrf::OperatorPubKey{point});

    // Round trip of a key and of no key; anything else is refused.
    for (const auto& value : {key, none}) {
        DataStream ss{Ser(value)};
        tvrf::OperatorPubKey decoded{RandomKey()};
        ss >> decoded;
        BOOST_CHECK(decoded == value);
    }
    auto bytes{Ser(key)};
    bytes[0] = 0x04;
    DataStream bad_prefix{bytes};
    tvrf::OperatorPubKey decoded;
    BOOST_CHECK_THROW(bad_prefix >> decoded, std::ios_base::failure);
    std::vector<uint8_t> not_on_curve(p384::POINT_SIZE, 0);
    not_on_curve[0] = 0x02;
    not_on_curve[48] = 0x01;
    DataStream bad_point{not_on_curve};
    BOOST_CHECK_THROW(bad_point >> decoded, std::ios_base::failure);
    BOOST_CHECK(!tvrf::OperatorPubKey::FromBytes(std::vector<uint8_t>(48, 0)).has_value());
}

// A masternode without a P-384 key is stored exactly as before the field existed.
BOOST_AUTO_TEST_CASE(masternode_state_encoding)
{
    CDeterministicMNState state;
    state.nVersion = ProTxVersion::BasicBLS;
    state.netInfo = NetInfoInterface::MakeNetInfo(state.nVersion);
    state.nRegisteredHeight = 1234;
    state.keyIDOwner = CKeyID{uint160{std::vector<uint8_t>(20, 0x11)}};

    const auto without{Ser(state)};
    // The stored version is the plain version: four little-endian bytes, no flag.
    BOOST_CHECK_EQUAL(without[0], ProTxVersion::BasicBLS);
    BOOST_CHECK_EQUAL(without[1] | without[2] | without[3], 0);

    state.pubKeyOperatorP384 = RandomKey();
    const auto with{Ser(state)};
    BOOST_CHECK_EQUAL(with.size(), without.size() + p384::POINT_SIZE);
    BOOST_CHECK_EQUAL(with[0], ProTxVersion::BasicBLS);
    BOOST_CHECK_EQUAL(with[3], 0x40);
    // Apart from the flag, the key is appended and nothing else moves.
    BOOST_CHECK(std::equal(without.begin() + 4, without.end(), with.begin() + 4));
    BOOST_CHECK(std::equal(with.end() - p384::POINT_SIZE, with.end(), state.pubKeyOperatorP384.Bytes().begin()));

    DataStream ss_with{with};
    CDeterministicMNState decoded;
    ss_with >> decoded;
    BOOST_CHECK(ss_with.empty());
    BOOST_CHECK_EQUAL(decoded.nVersion, int{ProTxVersion::BasicBLS});
    BOOST_CHECK(decoded.pubKeyOperatorP384 == state.pubKeyOperatorP384);
    BOOST_CHECK_EQUAL(decoded.nRegisteredHeight, 1234);

    // Reading a state without the key clears a key the object held before.
    DataStream ss_without{without};
    ss_without >> decoded;
    BOOST_CHECK(ss_without.empty());
    BOOST_CHECK(decoded.pubKeyOperatorP384.IsNull());
    BOOST_CHECK_EQUAL(decoded.nVersion, int{ProTxVersion::BasicBLS});

    // The flag with an all-zero key is not a valid state.
    auto flagged_null{with};
    std::fill(flagged_null.end() - p384::POINT_SIZE, flagged_null.end(), 0);
    DataStream ss_bad{flagged_null};
    BOOST_CHECK_THROW(ss_bad >> decoded, std::ios_base::failure);

    // Diffs: setting, replacing and clearing the key each travel as one field.
    CDeterministicMNState before{state};
    before.pubKeyOperatorP384 = tvrf::OperatorPubKey{};
    CDeterministicMNState replaced{state};
    replaced.pubKeyOperatorP384 = RandomKey();
    const std::pair<CDeterministicMNState, CDeterministicMNState> transitions[]{{before, state}, {state, replaced}, {state, before}};
    for (const auto& [from, to] : transitions) {
        const CDeterministicMNStateDiff diff{from, to};
        BOOST_CHECK_EQUAL(diff.fields, uint32_t{CDeterministicMNStateDiff::Field_pubKeyOperatorP384});
        DataStream ss{Ser(diff)};
        CDeterministicMNStateDiff decoded_diff;
        ss >> decoded_diff;
        BOOST_CHECK(ss.empty());
        CDeterministicMNState applied{from};
        decoded_diff.ApplyToState(applied);
        BOOST_CHECK(applied.pubKeyOperatorP384 == to.pubKeyOperatorP384);
        BOOST_CHECK_EQUAL(applied.nVersion, from.nVersion);
    }
    BOOST_CHECK_EQUAL((CDeterministicMNStateDiff{state, state}).fields, 0U);

    // Losing the BLS operator key loses the P-384 key with it.
    state.ResetOperatorFields();
    BOOST_CHECK(state.pubKeyOperatorP384.IsNull());
}

BOOST_AUTO_TEST_CASE(key_registration_payload)
{
    BOOST_CHECK_EQUAL(int{CProUpP384Tx::SPECIALTX_TYPE}, 18);

    const p384::Scalar seckey{tvrf::RandomScalar()};
    CProUpP384Tx payload;
    payload.proTxHash = uint256::ONE;
    payload.pubKeyP384 = tvrf::OperatorPubKey{p384::Point::MulGen(seckey)};
    payload.inputsHash = uint256::TWO;
    const uint256 sig_hash{::SerializeSigHash(payload)};
    payload.sigP384 = tvrf::SignEcdsa(seckey, sig_hash);
    CBLSSecretKey operator_key;
    operator_key.MakeNewKey();
    payload.sig = operator_key.Sign(sig_hash);

    // Neither signature is part of what is signed.
    BOOST_CHECK(::SerializeSigHash(payload) == sig_hash);
    BOOST_CHECK(tvrf::VerifyEcdsa(*payload.pubKeyP384.Get(), sig_hash, payload.sigP384));
    BOOST_CHECK(payload.sig.VerifyInsecure(operator_key.GetPublicKey(), sig_hash));

    const auto bytes{Ser(payload)};
    BOOST_CHECK_EQUAL(bytes.size(), 2U + 32 + p384::POINT_SIZE + 32 + tvrf::ECDSA_SIG_SIZE + CBLSSignature::SerSize);
    DataStream ss{bytes};
    CProUpP384Tx decoded;
    ss >> decoded;
    BOOST_CHECK(ss.empty());
    BOOST_CHECK(decoded.proTxHash == payload.proTxHash);
    BOOST_CHECK(decoded.pubKeyP384 == payload.pubKeyP384);
    BOOST_CHECK(decoded.sigP384 == payload.sigP384);
    BOOST_CHECK(decoded.sig == payload.sig);
    BOOST_CHECK(::SerializeSigHash(decoded) == sig_hash);

    TxValidationState state;
    BOOST_CHECK(payload.IsTriviallyValid(state));

    CProUpP384Tx no_key{payload};
    no_key.pubKeyP384 = tvrf::OperatorPubKey{};
    BOOST_CHECK(!no_key.IsTriviallyValid(state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-protx-p384-key");

    // The version names who authorises: the current P-384 key (2) or the owner (3) in place of the BLS key (1)
    CProUpP384Tx by_current_key{payload};
    by_current_key.nVersion = CProUpP384Tx::VERSION_KEY_AUTH;
    by_current_key.sigCurrentKey = tvrf::SignEcdsa(*p384::Scalar::FromBytes(std::vector<uint8_t>(p384::SCALAR_SIZE, 7)),
                                                   ::SerializeSigHash(by_current_key));
    BOOST_CHECK(by_current_key.IsTriviallyValid(state));
    BOOST_CHECK(::SerializeSigHash(by_current_key) != sig_hash);
    BOOST_CHECK_EQUAL(Ser(by_current_key).size(), 2U + 32 + p384::POINT_SIZE + 32 + 2 * tvrf::ECDSA_SIG_SIZE);
    {
        DataStream stream{Ser(by_current_key)};
        CProUpP384Tx read;
        stream >> read;
        BOOST_CHECK(stream.empty() && read.sigCurrentKey == by_current_key.sigCurrentKey && read.sig == CBLSSignature{});
    }
    CProUpP384Tx by_owner{payload};
    by_owner.nVersion = CProUpP384Tx::VERSION_OWNER_AUTH;
    by_owner.vchSig.assign(65, 0x42);
    BOOST_CHECK(by_owner.IsTriviallyValid(state));
    BOOST_CHECK_EQUAL(Ser(by_owner).size(), 2U + 32 + p384::POINT_SIZE + 32 + tvrf::ECDSA_SIG_SIZE + 1 + 65);
    {
        DataStream stream{Ser(by_owner)};
        CProUpP384Tx read;
        stream >> read;
        BOOST_CHECK(stream.empty() && read.vchSig == by_owner.vchSig);
    }

    // By the share owners of a shared masternode: a count and that many compact signatures
    CProUpP384Tx by_share_owners{by_owner};
    by_share_owners.nVersion = CProUpP384Tx::VERSION_SHARE_OWNERS_AUTH;
    by_share_owners.vchSigs.assign(3, CompactSignature{});
    by_share_owners.vchSigs[1][7] = 0x42;
    BOOST_CHECK(by_share_owners.IsTriviallyValid(state) && !by_share_owners.IsOperatorAuth());
    BOOST_CHECK_EQUAL(Ser(by_share_owners).size(), 2U + 32 + p384::POINT_SIZE + 32 + tvrf::ECDSA_SIG_SIZE + 1 + 3 * 65);
    {
        DataStream stream{Ser(by_share_owners)};
        CProUpP384Tx read;
        stream >> read;
        BOOST_CHECK(stream.empty() && read.vchSigs == by_share_owners.vchSigs && read.vchSig.empty());
    }
    // the signatures authorise the payload and are no part of what they sign
    BOOST_CHECK(::SerializeSigHash(by_share_owners) != sig_hash);
    by_share_owners.vchSigs.clear();
    by_share_owners.nVersion = CProUpP384Tx::VERSION_OWNER_AUTH;
    BOOST_CHECK(::SerializeSigHash(by_share_owners) == ::SerializeSigHash(by_owner));

    for (const uint16_t version : {uint16_t{0}, uint16_t{5}}) {
        CProUpP384Tx wrong_version{payload};
        wrong_version.nVersion = version;
        TxValidationState version_state;
        BOOST_CHECK(!wrong_version.IsTriviallyValid(version_state));
        BOOST_CHECK_EQUAL(version_state.GetRejectReason(), "bad-protx-version");
        // An unknown version stops after the version, so it never parses as a payload.
        BOOST_CHECK_EQUAL(Ser(wrong_version).size(), 2U);
    }

    // An operator's service update or revocation authorised by the P-384 key: a flag in the version, the
    // ECDSA signature in place of the BLS one, and the flag is part of what is signed.
    CProUpRevTx revoke;
    revoke.nVersion = ProTxVersion::BasicBLS;
    revoke.proTxHash = payload.proTxHash;
    const uint256 bls_revoke_hash{::SerializeSigHash(revoke)};
    const size_t bls_revoke_size{Ser(revoke).size()};
    revoke.fP384Auth = true;
    revoke.sigP384 = by_current_key.sigCurrentKey;
    BOOST_CHECK(::SerializeSigHash(revoke) != bls_revoke_hash);
    BOOST_CHECK_EQUAL(Ser(revoke).size(), bls_revoke_size);
    BOOST_CHECK_EQUAL(Ser(revoke)[1], 0x01); // version 0x0102, little-endian
    {
        DataStream stream{Ser(revoke)};
        CProUpRevTx read;
        stream >> read;
        BOOST_CHECK(stream.empty() && read.fP384Auth && read.nVersion == ProTxVersion::BasicBLS && read.sigP384 == revoke.sigP384);
    }
    // Where the deployment cannot activate, the flagged version is an unknown version
    const auto flagged_bytes{Ser(revoke)};
    Consensus::g_p384_possible = false;
    {
        DataStream stream{flagged_bytes};
        CProUpRevTx read;
        stream >> read;
        BOOST_CHECK(!stream.empty() && !read.fP384Auth && read.nVersion == (ProTxVersion::BasicBLS | ProTxVersion::P384_AUTH_FLAG));
    }
    Consensus::g_p384_possible = true;

    // As a transaction payload: the wrong type or trailing bytes give nothing.
    CMutableTransaction tx;
    tx.nVersion = 3;
    tx.nType = TRANSACTION_PROVIDER_UPDATE_P384_KEY;
    SetTxPayload(tx, payload);
    BOOST_CHECK(GetTxPayload<CProUpP384Tx>(CTransaction{tx}).has_value());
    BOOST_CHECK(IsProviderTx(CTransaction{tx}));
    tx.vExtraPayload.push_back(0);
    BOOST_CHECK(!GetTxPayload<CProUpP384Tx>(CTransaction{tx}).has_value());
    tx.vExtraPayload.pop_back();
    tx.nType = TRANSACTION_PROVIDER_UPDATE_REVOKE;
    BOOST_CHECK(!GetTxPayload<CProUpP384Tx>(CTransaction{tx}, /*assert_type=*/false).has_value());
}

// The chain is checked from the first block of the sequence that is connected with the deployment active
BOOST_AUTO_TEST_CASE(first_switch_check_is_never_before_the_deployment)
{
    Consensus::Params params{Params().GetConsensus()};
    const int activation{260};
    const auto first = [&](int delay, int period) {
        params.nP384ExclusiveDelay = delay;
        params.nP384SwitchPeriod = period;
        return llmq::FirstP384SwitchCheckHeight(activation, params);
    };
    // a delay above the period: one period and a block before the earliest start of the stage
    BOOST_CHECK_EQUAL(first(49, 24), 284);
    BOOST_CHECK_EQUAL(first(24, 24), 259);
    BOOST_CHECK_EQUAL(first(25, 24), 260);
    // a delay below the period: the sequence starts before the deployment, where nothing is checked
    BOOST_CHECK_EQUAL(first(10, 24), 269);
    BOOST_CHECK_EQUAL(first(0, 100), 259);
    BOOST_CHECK_EQUAL(first(0, 1), 259);
    for (int delay{0}; delay < 70; ++delay) {
        for (int period{1}; period < 50; ++period) {
            const int64_t height{first(delay, period)};
            // block A - 1 is the first that is connected with the deployment active for the next
            BOOST_CHECK(height >= activation - 1 && height < activation - 1 + std::max(period, delay - period + 1));
            BOOST_CHECK_EQUAL((height - (activation + delay - period - 1)) % period, 0);
            if (delay >= period) BOOST_CHECK_EQUAL(height, activation + delay - period - 1);
        }
    }
}

// A quorum's certificate counts the shares of its valid members only
BOOST_AUTO_TEST_CASE(certificate_signers_are_valid_members)
{
    const auto& llmq_params{LLMQ(Params(), LLMQType::LLMQ_P384_CHAINLOCKS)};
    const size_t size{static_cast<size_t>(llmq_params.size)}, threshold{static_cast<size_t>(llmq_params.threshold)};
    BOOST_REQUIRE(size == 3 && threshold == 2);
    const tvrf::Dealing dealing{tvrf::Deal(threshold, size)};
    const tvrf::QuorumKey key{dealing.vvec, size};
    const uint256 sign_hash{uint256S("0x384")};
    const tvrf::MessageContext ctx{sign_hash};
    const auto certificate = [&](uint16_t a, uint16_t b) {
        const auto cert{tvrf::BuildCertificate(size, threshold, {{a, tvrf::Evaluate(dealing.shares[a], key.PublicShare(a), ctx)},
                                                                 {b, tvrf::Evaluate(dealing.shares[b], key.PublicShare(b), ctx)}})};
        BOOST_REQUIRE(cert.has_value());
        // every pair of shares of the dealt key is a certificate for the vector alone
        BOOST_CHECK(tvrf::VerifyCertificate(key, sign_hash, *cert));
        return tvrf::LazyCertificate{*cert};
    };

    CBLSWorker worker;
    CBlockIndex base;
    const auto quorum = [&](size_t member_count, std::vector<bool> valid) {
        auto qc{std::make_unique<llmq::CFinalCommitment>()};
        qc->llmqType = llmq_params.type;
        qc->nVersion = llmq::CFinalCommitment::P384_NON_INDEXED_QUORUM_VERSION;
        qc->validMembers = std::move(valid);
        qc->p384Vvec = tvrf::LazyPoints{dealing.vvec};
        std::vector<CDeterministicMNCPtr> members;
        for (size_t i{0}; i < member_count; ++i) members.push_back(std::make_shared<const CDeterministicMN>(i));
        return llmq::CQuorum{llmq_params, worker, std::move(qc), &base, uint256::ONE, members};
    };

    const auto all_valid{quorum(3, {true, true, true})};
    BOOST_CHECK(all_valid.VerifyP384(sign_hash, certificate(0, 1)));
    BOOST_CHECK(all_valid.VerifyP384(sign_hash, certificate(1, 2)));
    BOOST_CHECK(!all_valid.VerifyP384(uint256S("0x385"), certificate(1, 2)));

    // member 2 was excluded by the DKG: its share fits the vector, and does not count
    const auto one_excluded{quorum(3, {true, true, false})};
    BOOST_CHECK(one_excluded.VerifyP384(sign_hash, certificate(0, 1)));
    BOOST_CHECK(!one_excluded.VerifyP384(sign_hash, certificate(0, 2)));
    BOOST_CHECK(!one_excluded.VerifyP384(sign_hash, certificate(1, 2)));

    // a quorum of two members under a type of three: there is no member 2
    const auto two_members{quorum(2, {true, true, false})};
    BOOST_CHECK(two_members.VerifyP384(sign_hash, certificate(0, 1)));
    BOOST_CHECK(!two_members.VerifyP384(sign_hash, certificate(1, 2)));
}

BOOST_AUTO_TEST_SUITE_END()

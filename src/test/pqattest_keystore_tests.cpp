// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <hash.h>
#include <pqattest/attkey.h>
#include <pqattest/keystore.h>
#include <test/util/setup_common.h>
#include <util/fs.h>

#include <boost/test/unit_test.hpp>

#include <cstdio>
#include <fstream>
#include <memory>
#include <set>
#include <string>
#include <vector>

using namespace pqattest;

namespace {
constexpr int HEIGHT{10};
constexpr int START{5000};
constexpr int LAST{START + (1 << HEIGHT) - static_cast<int>(XMSS_MANAGEMENT_LEAVES) - 1};
const uint256 CHAIN_ID{uint256S("c0ffee")};
//! Bytes of one journal record and of the journal header (magic and key id)
constexpr size_t RECORD_SIZE{45};
constexpr size_t HEADER_SIZE{36};

uint256 BlockHash(uint32_t n) { return (HashWriter{} << std::string{"pqattest_keystore_tests"} << n).GetHash(); }

std::unique_ptr<SigningKey> NewKey(const fs::path& dir, Scheme scheme, uint8_t seed_byte = 1)
{
    const SecureVector seed(scheme == Scheme::XMSS ? xmss::SEED_SIZE : mldsa65::SEED_SIZE, seed_byte);
    std::string error;
    auto key{SigningKey::GenerateFromSeed(dir, scheme, HEIGHT, seed, /*threads=*/2, error)};
    BOOST_REQUIRE_MESSAGE(key, error);
    return key;
}

std::unique_ptr<SigningKey> LoadKey(const fs::path& dir)
{
    std::string error;
    auto key{SigningKey::Load(dir, /*threads=*/2, error)};
    BOOST_REQUIRE_MESSAGE(key, error);
    return key;
}

CAttestationKey Registered(const SigningKey& key, int32_t start = START)
{
    return CAttestationKey{static_cast<uint8_t>(key.GetScheme()), key.GetScheme() == Scheme::XMSS ? start : 0,
                           key.PubKey()};
}

std::string Sign(SigningKey& key, const CAttestationKey& registered, int32_t height, uint32_t block,
                 std::vector<uint8_t>* out = nullptr)
{
    std::vector<uint8_t> sig;
    const SignError error{key.SignAttestation(registered, CHAIN_ID, height, BlockHash(block), sig)};
    if (error == SignError::OK) {
        BOOST_CHECK(VerifyAttestation(registered, CHAIN_ID, height, BlockHash(block), sig));
    } else {
        BOOST_CHECK(sig.empty());
    }
    if (out != nullptr) *out = sig;
    return SignErrorString(error);
}

uintmax_t JournalSize(const fs::path& dir) { return fs::file_size(dir / "journal.dat"); }
} // namespace

BOOST_FIXTURE_TEST_SUITE(pqattest_keystore_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(one_message_per_height)
{
    for (const Scheme scheme : {Scheme::MLDSA65, Scheme::XMSS}) {
        const fs::path dir{m_args.GetDataDirBase() / fs::u8path(strprintf("one-per-height-%d", static_cast<int>(scheme)))};
        auto key{NewKey(dir, scheme)};
        const CAttestationKey registered{Registered(*key)};
        BOOST_CHECK_EQUAL(*key->Floor(), 0);
        BOOST_CHECK_EQUAL(JournalSize(dir), HEADER_SIZE);
        // An XMSS key records the start height it is first used with, once.
        const size_t binding{scheme == Scheme::XMSS ? 1U : 0U};

        std::vector<uint8_t> first, again;
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 7, 1, &first), "ok");
        BOOST_CHECK_EQUAL(JournalSize(dir), HEADER_SIZE + (1 + binding) * RECORD_SIZE);
        // The same block again: a signature, and no second record.
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 7, 1, &again), "ok");
        BOOST_CHECK_EQUAL(JournalSize(dir), HEADER_SIZE + (1 + binding) * RECORD_SIZE);
        if (scheme == Scheme::XMSS) BOOST_CHECK(first == again);
        // Another block at that height: refused, whatever the order of arrival.
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 7, 2), "already signed a different message");
        BOOST_CHECK_EQUAL(JournalSize(dir), HEADER_SIZE + (1 + binding) * RECORD_SIZE);
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 8, 2), "ok");
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 6, 3), "ok");

        // A key that is not the registered one signs nothing.
        const CAttestationKey foreign{static_cast<uint8_t>(scheme), registered.StartHeight(),
                                      std::vector<uint8_t>(registered.PubKey().size(), 0x42)};
        BOOST_CHECK_EQUAL(Sign(*key, foreign, START + 9, 1), "key does not cover this height");

        const auto info{key->GetInfo()};
        BOOST_CHECK_EQUAL(info.attested_heights, 3U);
        BOOST_CHECK_EQUAL(*info.highest_attested_height, START + 8);
        BOOST_CHECK(!info.journal_lost);

        // After a restart the journal still refuses, and what it holds can be signed again.
        key.reset();
        key = LoadKey(dir);
        BOOST_CHECK(!key->Floor());
        BOOST_CHECK_EQUAL(key->GetInfo().attested_heights, 3U);
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 7, 2), "already signed a different message");
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 7, 1, &again), "ok");
        if (scheme == Scheme::XMSS) BOOST_CHECK(first == again);
        // Nothing new is attested until the caller has said from where on it is safe.
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 20, 1), "height is below the restart floor");
        key->SetFloor(START + 15);
        key->SetFloor(START + 12);
        BOOST_CHECK_EQUAL(*key->Floor(), START + 15);
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 14, 1), "height is below the restart floor");
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 15, 1), "ok");
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 20, 1), "ok");
        BOOST_CHECK_EQUAL(JournalSize(dir), HEADER_SIZE + (5 + binding) * RECORD_SIZE);
    }
}

BOOST_AUTO_TEST_CASE(xmss_leaves_are_never_reused)
{
    const fs::path dir{m_args.GetDataDirBase() / "xmss-leaves"};
    auto key{NewKey(dir, Scheme::XMSS)};
    const CAttestationKey registered{Registered(*key)};
    BOOST_CHECK_EQUAL(*key->XmssHeight(), HEIGHT);
    BOOST_CHECK_EQUAL(registered.LastHeight(), LAST);

    // The key's range: nothing before its start height, the last leaf at its last height, nothing after.
    BOOST_CHECK_EQUAL(Sign(*key, registered, START - 1, 1), "key does not cover this height");
    std::vector<uint8_t> sig;
    BOOST_CHECK_EQUAL(Sign(*key, registered, START, 1, &sig), "ok");
    BOOST_CHECK_EQUAL(*xmss::LeafIndex(sig), XMSS_MANAGEMENT_LEAVES);
    BOOST_CHECK_EQUAL(Sign(*key, registered, LAST, 1, &sig), "ok");
    BOOST_CHECK_EQUAL(*xmss::LeafIndex(sig), (uint32_t{1} << HEIGHT) - 1);
    BOOST_CHECK_EQUAL(Sign(*key, registered, LAST + 1, 1), "key does not cover this height");

    // Registered again from another start height, the same leaves would stand for other
    // heights: the key attests under the start height it was first used with and no other.
    BOOST_CHECK_EQUAL(*key->BoundStartHeight(), START);
    const CAttestationKey shifted{Registered(*key, START - 3)};
    BOOST_CHECK_EQUAL(*shifted.LeafForHeight(START - 3), *registered.LeafForHeight(START));
    BOOST_CHECK_EQUAL(Sign(*key, shifted, START - 3, 1), "key is bound to another start height");
    BOOST_CHECK_EQUAL(Sign(*key, shifted, START + 5, 1), "key is bound to another start height");
    BOOST_CHECK(key->BindStartHeight(START - 3) == SignError::START_HEIGHT_MISMATCH);
    BOOST_CHECK(key->BindStartHeight(START) == SignError::OK);
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 1, 1), "ok");

    // Sixteen management messages, each under its own leaf; the same message keeps its leaf.
    std::set<uint32_t> leaves;
    std::vector<uint8_t> first_management;
    for (uint32_t i = 0; i < XMSS_MANAGEMENT_LEAVES; ++i) {
        BOOST_REQUIRE(key->SignManagement(BlockHash(100 + i), sig) == SignError::OK);
        BOOST_CHECK(VerifyManagement(registered, BlockHash(100 + i), sig));
        BOOST_CHECK(leaves.insert(*xmss::LeafIndex(sig)).second);
        BOOST_CHECK_LT(*xmss::LeafIndex(sig), XMSS_MANAGEMENT_LEAVES);
        if (i == 0) first_management = sig;
    }
    BOOST_CHECK_EQUAL(key->GetInfo().management_leaves_used, XMSS_MANAGEMENT_LEAVES);
    BOOST_CHECK(key->SignManagement(BlockHash(100), sig) == SignError::OK);
    BOOST_CHECK(sig == first_management);
    BOOST_CHECK(key->SignManagement(BlockHash(999), sig) == SignError::NO_MANAGEMENT_LEAF);
    BOOST_CHECK(sig.empty());

    // All of it holds after a restart.
    key.reset();
    key = LoadKey(dir);
    key->SetFloor(START);
    BOOST_CHECK_EQUAL(key->GetInfo().management_leaves_used, XMSS_MANAGEMENT_LEAVES);
    BOOST_CHECK(key->SignManagement(BlockHash(100), sig) == SignError::OK);
    BOOST_CHECK(sig == first_management);
    BOOST_CHECK(key->SignManagement(BlockHash(999), sig) == SignError::NO_MANAGEMENT_LEAF);
    BOOST_CHECK_EQUAL(*key->BoundStartHeight(), START);
    BOOST_CHECK_EQUAL(Sign(*key, shifted, START + 6, 1), "key is bound to another start height");
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 1, 2), "already signed a different message");
    BOOST_CHECK_EQUAL(Sign(*key, registered, LAST, 2), "already signed a different message");
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 2, 1), "ok");
    BOOST_CHECK(key->HasManagementRecord(BlockHash(100)));
    BOOST_CHECK(!key->HasManagementRecord(BlockHash(999)));
    // An attestation is not a management record, whatever its message.
    BOOST_CHECK(!key->HasManagementRecord(AttestationHash(CHAIN_ID, START + 2, BlockHash(1))));
}

BOOST_AUTO_TEST_CASE(start_height_is_bound_before_the_first_signature)
{
    const fs::path dir{m_args.GetDataDirBase() / "xmss-binding"};
    auto key{NewKey(dir, Scheme::XMSS)};
    BOOST_CHECK(!key->BoundStartHeight());
    // Preparing a registration binds the key; so does the first attestation.
    BOOST_CHECK(key->BindStartHeight(START) == SignError::OK);
    BOOST_CHECK(key->BindStartHeight(START) == SignError::OK);
    BOOST_CHECK(key->BindStartHeight(START + 1) == SignError::START_HEIGHT_MISMATCH);
    BOOST_CHECK_EQUAL(JournalSize(dir), HEADER_SIZE + RECORD_SIZE);
    key.reset();
    key = LoadKey(dir);
    key->SetFloor(START);
    BOOST_CHECK_EQUAL(*key->BoundStartHeight(), START);
    BOOST_CHECK_EQUAL(Sign(*key, Registered(*key, START + 1), START + 4, 1), "key is bound to another start height");
    BOOST_CHECK_EQUAL(Sign(*key, Registered(*key, START), START + 4, 1), "ok");

    // A stateless key has no leaves to bind.
    auto mldsa{NewKey(m_args.GetDataDirBase() / "mldsa-binding", Scheme::MLDSA65)};
    BOOST_CHECK(mldsa->BindStartHeight(7) == SignError::OK);
    BOOST_CHECK(!mldsa->BoundStartHeight());

    // Management leaves can be switched off for good.
    std::vector<uint8_t> sig;
    BOOST_CHECK(key->SignManagement(BlockHash(100), sig) == SignError::OK);
    key->DisableManagement();
    BOOST_CHECK(key->GetInfo().journal_lost);
    BOOST_CHECK(key->SignManagement(BlockHash(101), sig) == SignError::NO_MANAGEMENT_LEAF);
    key.reset();
    key = LoadKey(dir);
    BOOST_CHECK(key->GetInfo().journal_lost);
    BOOST_CHECK(key->SignManagement(BlockHash(101), sig) == SignError::NO_MANAGEMENT_LEAF);
}

BOOST_AUTO_TEST_CASE(damaged_files)
{
    const fs::path dir{m_args.GetDataDirBase() / "damaged"};
    auto key{NewKey(dir, Scheme::XMSS)};
    const CAttestationKey registered{Registered(*key)};
    std::vector<uint8_t> sig_before;
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 1, 1, &sig_before), "ok");
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 2, 1), "ok");
    std::vector<uint8_t> management;
    BOOST_REQUIRE(key->SignManagement(BlockHash(100), management) == SignError::OK);
    key.reset();
    BOOST_CHECK_EQUAL(JournalSize(dir), HEADER_SIZE + 4 * RECORD_SIZE);

    // A record cut short by a crash was never followed by a signature: it is dropped.
    {
        std::ofstream journal{dir / "journal.dat", std::ios::binary | std::ios::app};
        journal << std::string(RECORD_SIZE - 7, '\x01');
    }
    key = LoadKey(dir);
    BOOST_CHECK_EQUAL(JournalSize(dir), HEADER_SIZE + 4 * RECORD_SIZE);
    BOOST_CHECK(!key->GetInfo().journal_lost);
    BOOST_CHECK_EQUAL(key->GetInfo().attested_heights, 2U);
    key->SetFloor(START + 3);
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 3, 1), "ok");
    key.reset();

    // So is a whole last record of zeros, which a file system can leave behind.
    {
        std::ofstream journal{dir / "journal.dat", std::ios::binary | std::ios::app};
        journal << std::string(RECORD_SIZE, '\0');
    }
    const uintmax_t intact_size{HEADER_SIZE + 5 * RECORD_SIZE};
    BOOST_CHECK_EQUAL(JournalSize(dir), intact_size + RECORD_SIZE);
    key = LoadKey(dir);
    BOOST_CHECK_EQUAL(JournalSize(dir), intact_size);
    BOOST_CHECK_EQUAL(key->GetInfo().attested_heights, 3U);
    key.reset();
    // A whole last record that is neither is a record that may have signed something:
    // dropping it would free its leaf, so the key refuses to load until the file is put right.
    {
        std::ofstream journal{dir / "journal.dat", std::ios::binary | std::ios::app};
        journal << std::string(RECORD_SIZE, '\x01');
    }
    {
        std::string load_error;
        BOOST_CHECK(SigningKey::Load(dir, 2, load_error) == nullptr);
        BOOST_CHECK(!load_error.empty());
    }
    fs::resize_file(dir / "journal.dat", intact_size);

    // A tree cache that does not belong to the key is recomputed, not trusted.
    {
        std::fstream tree{dir / "tree.dat", std::ios::binary | std::ios::in | std::ios::out};
        tree.seekp(40);
        tree << "garbage";
    }
    key = LoadKey(dir);
    std::vector<uint8_t> sig_after;
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 1, 1, &sig_after), "ok");
    BOOST_CHECK(sig_after == sig_before);
    key.reset();
    fs::remove(dir / "tree.dat");
    key = LoadKey(dir);
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 1, 1, &sig_after), "ok");
    BOOST_CHECK(sig_after == sig_before);
    key.reset();

    // A record damaged in the middle makes everything the journal says doubtful: the key refuses to load.
    {
        std::fstream journal{dir / "journal.dat", std::ios::binary | std::ios::in | std::ios::out};
        journal.seekp(HEADER_SIZE + RECORD_SIZE + 10);
        journal << "x";
    }
    std::string error;
    BOOST_CHECK(SigningKey::Load(dir, 2, error) == nullptr);
    BOOST_CHECK(!error.empty());

    // Without a journal the key works again, with what cannot be known switched off:
    // no management leaves, and no height below the floor its user sets.
    fs::remove(dir / "journal.dat");
    key = LoadKey(dir);
    BOOST_CHECK(key->GetInfo().journal_lost);
    BOOST_CHECK(!key->Floor());
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 1, 1), "height is below the restart floor");
    key->SetFloor(START + 10);
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 2, 2), "height is below the restart floor");
    BOOST_CHECK_EQUAL(Sign(*key, registered, START + 10, 1), "ok");
    std::vector<uint8_t> sig;
    BOOST_CHECK(key->SignManagement(BlockHash(100), sig) == SignError::NO_MANAGEMENT_LEAF);
    BOOST_CHECK(key->SignManagement(BlockHash(101), sig) == SignError::NO_MANAGEMENT_LEAF);
    key.reset();
    // The loss is on record: it is still known after the next restart.
    key = LoadKey(dir);
    BOOST_CHECK(key->GetInfo().journal_lost);
    BOOST_CHECK(key->SignManagement(BlockHash(101), sig) == SignError::NO_MANAGEMENT_LEAF);
    BOOST_CHECK_EQUAL(key->GetInfo().attested_heights, 1U);
    key.reset();

    // The journal of another key is not this key's record.
    const fs::path other_dir{m_args.GetDataDirBase() / "damaged-other"};
    NewKey(other_dir, Scheme::XMSS, /*seed_byte=*/2).reset();
    fs::remove(dir / "journal.dat");
    fs::copy_file(other_dir / "journal.dat", dir / "journal.dat", fs::copy_options::none);
    key = LoadKey(dir);
    BOOST_CHECK(key->GetInfo().journal_lost);
    BOOST_CHECK(fs::exists(dir / "journal.dat.unusable"));
    key.reset();

    // A damaged key file is refused.
    {
        std::fstream key_file{dir / "key.dat", std::ios::binary | std::ios::in | std::ios::out};
        key_file.seekp(20);
        key_file << "x";
    }
    BOOST_CHECK(SigningKey::Load(dir, 2, error) == nullptr);
    BOOST_CHECK(SigningKey::Load(m_args.GetDataDirBase() / "no-such-key", 2, error) == nullptr);
    // A key is never generated over an existing one.
    const SecureVector seed(xmss::SEED_SIZE, 9);
    BOOST_CHECK(SigningKey::GenerateFromSeed(other_dir, Scheme::XMSS, HEIGHT, seed, 2, error) == nullptr);
    BOOST_CHECK(SigningKey::GenerateFromSeed(m_args.GetDataDirBase() / "bad-height", Scheme::XMSS, 11, seed, 2, error) ==
                nullptr);
    BOOST_CHECK(SigningKey::GenerateFromSeed(m_args.GetDataDirBase() / "bad-seed", Scheme::MLDSA65, 0, seed, 2, error) ==
                nullptr);
}

BOOST_AUTO_TEST_CASE(key_store_directory)
{
    const fs::path dir{m_args.GetDataDirBase() / "pqcl" / "keys"};
    uint256 mldsa_id, xmss_id;
    {
        KeyStore store{dir};
        BOOST_CHECK(store.LoadAll(2).empty());
        BOOST_CHECK(store.All().empty());
        std::string error;
        const auto mldsa{store.Generate(Scheme::MLDSA65, 0, 2, error)};
        BOOST_REQUIRE_MESSAGE(mldsa, error);
        const auto xmss_key{store.Generate(Scheme::XMSS, HEIGHT, 2, error)};
        BOOST_REQUIRE_MESSAGE(xmss_key, error);
        mldsa_id = mldsa->GetId();
        xmss_id = xmss_key->GetId();
        BOOST_CHECK(mldsa_id != xmss_id);
        BOOST_CHECK(store.Get(mldsa_id) == mldsa);
        BOOST_CHECK_EQUAL(store.All().size(), 2U);
        // A key made in this process cannot have signed anything in an earlier one
        BOOST_CHECK_EQUAL(*mldsa->Floor(), 0);
        BOOST_CHECK(fs::is_directory(dir / fs::u8path(xmss_id.ToString())));
        BOOST_CHECK(store.Generate(Scheme::XMSS, 12, 2, error) == nullptr);
        // An interrupted generation leaves nothing behind that would load.
        BOOST_CHECK(store.Generate(Scheme::XMSS, HEIGHT, 2, error, [] { return true; }) == nullptr);
    }
    fs::create_directories(dir / "tmp-leftover");
    fs::create_directories(dir / "not-a-key");
    // A copy of a key's directory would be a second journal for the same key.
    fs::copy(dir / fs::u8path(xmss_id.ToString()), dir / "copy-of-a-key", fs::copy_options::recursive);
    KeyStore store{dir};
    const auto errors{store.LoadAll(2)};
    BOOST_CHECK_EQUAL(errors.size(), 2U);
    BOOST_CHECK_EQUAL(store.All().size(), 2U);
    BOOST_REQUIRE(store.Get(xmss_id));
    // A key that has been through a restart has no floor: its user sets one.
    BOOST_CHECK(!store.Get(xmss_id)->Floor());
    BOOST_CHECK_EQUAL(*store.Get(xmss_id)->XmssHeight(), HEIGHT);
    BOOST_CHECK(store.Get(BlockHash(1)) == nullptr);
}

BOOST_AUTO_TEST_CASE(one_block_per_height_across_the_keys_of_a_node)
{
    // A masternode's key is replaced on one of two branches. Each key's journal is clean for a
    // height the other key attested: the rule is kept by the store they are both in.
    KeyStore store{m_args.GetDataDirBase() / "pqcl" / "two-keys"};
    std::string error;
    const auto old_key{store.Generate(Scheme::MLDSA65, 0, 2, error)};
    BOOST_REQUIRE_MESSAGE(old_key, error);
    const auto new_key{store.Generate(Scheme::XMSS, HEIGHT, 2, error)};
    BOOST_REQUIRE_MESSAGE(new_key, error);
    for (const auto& key : {old_key, new_key}) key->SetFloor(0);
    const auto sign = [&](const std::shared_ptr<SigningKey>& key, int32_t height, uint32_t block) {
        std::vector<uint8_t> sig;
        const SignError result{
            store.SignAttestation(*key, Registered(*key), CHAIN_ID, height, BlockHash(block), sig)};
        BOOST_CHECK_EQUAL(sig.empty(), result != SignError::OK);
        return SignErrorString(result);
    };
    BOOST_CHECK_EQUAL(sign(old_key, START + 5, 1), "ok");
    BOOST_CHECK_EQUAL(sign(new_key, START + 5, 2), "already signed a different message");
    BOOST_CHECK(!new_key->AttestedMessage(START + 5));
    // The same block with the other key is the same vote, and other heights are free
    BOOST_CHECK_EQUAL(sign(new_key, START + 5, 1), "ok");
    BOOST_CHECK_EQUAL(sign(new_key, START + 6, 2), "ok");
    BOOST_CHECK_EQUAL(sign(old_key, START + 6, 3), "already signed a different message");
    BOOST_CHECK_EQUAL(sign(old_key, START + 6, 2), "ok");
}

BOOST_AUTO_TEST_CASE(a_damaged_tree_file_costs_no_leaf)
{
    const fs::path dir{m_args.GetDataDirBase() / "damaged-tree"};
    uint256 id;
    {
        const auto key{NewKey(dir, Scheme::XMSS)};
        id = key->GetId();
    }
    const auto flip = [&](long offset) {
        std::FILE* file{fsbridge::fopen(dir / "tree.dat", "rb+")};
        BOOST_REQUIRE(file != nullptr);
        BOOST_REQUIRE_EQUAL(std::fseek(file, offset, SEEK_SET), 0);
        const int byte{std::fgetc(file)};
        BOOST_REQUIRE_EQUAL(std::fseek(file, offset, SEEK_SET), 0);
        std::fputc(byte ^ 0x01, file);
        std::fclose(file);
    };
    // A leaf, and an inner node on no path that the root check sees: both are found when the
    // key is loaded, before any leaf is put on record for a signature that cannot be made.
    const long leaves{long{1} << HEIGHT};
    for (const long node : {long{5}, leaves + 3, 2 * leaves - 4}) {
        flip(node * 32 + 7);
        auto key{LoadKey(dir)};
        BOOST_CHECK(key->GetId() == id);
        key->SetFloor(0);
        const CAttestationKey registered{Registered(*key)};
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + static_cast<int32_t>(node % 64), 1), "ok");
        std::vector<uint8_t> sig;
        BOOST_CHECK(key->SignManagement(BlockHash(900), sig) == SignError::OK);
        BOOST_CHECK(VerifyManagement(registered, BlockHash(900), sig));
        BOOST_CHECK_EQUAL(key->GetInfo().management_leaves_used, 1U);
    }
    // Damage while the key is in use: the signature fails its self-check, the tree is computed
    // again and the same leaf signs the same message.
    {
        auto key{LoadKey(dir)};
        key->SetFloor(0);
        const CAttestationKey registered{Registered(*key)};
        flip((leaves + 40) * 32);
        flip(80 * 32);
        flip(81 * 32);
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 80 - 16, 7), "ok");
        BOOST_CHECK_EQUAL(Sign(*key, registered, START + 81 - 16, 7), "ok");
        std::vector<uint8_t> sig;
        BOOST_CHECK(key->SignManagement(BlockHash(901), sig) == SignError::OK);
        BOOST_CHECK(VerifyManagement(registered, BlockHash(901), sig));
        BOOST_CHECK_EQUAL(key->GetInfo().management_leaves_used, 2U);
    }
}

BOOST_AUTO_TEST_SUITE_END()

// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqattest/keystore.h>

#include <crypto/common.h>
#include <crypto/sha256.h>
#include <logging.h>
#include <random.h>
#include <tinyformat.h>
#include <util/fs_helpers.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <thread>

namespace pqattest {
namespace {

constexpr std::array<uint8_t, 4> KEY_MAGIC{'P', 'Q', 'K', '1'};
constexpr std::array<uint8_t, 4> JOURNAL_MAGIC{'P', 'Q', 'J', '1'};
using keyfile::Checksum;
using keyfile::JOURNAL_HEADER_SIZE;
constexpr size_t RECORD_SIZE{keyfile::JOURNAL_RECORD_SIZE};
constexpr size_t RECORD_BODY_SIZE{RECORD_SIZE - 4};

const char* const KEY_FILE{"key.dat"};
const char* const JOURNAL_FILE{"journal.dat"};
const char* const TREE_FILE{"tree.dat"};

Span<const uint8_t> HashBytes(const uint256& hash) { return {hash.begin(), hash.size()}; }

Span<const uint8_t> ContextBytes()
{
    return {reinterpret_cast<const uint8_t*>(MLDSA_CONTEXT.data()), MLDSA_CONTEXT.size()};
}

/** Writes a whole file and makes it durable before it takes its final name. */
bool WriteFileDurably(const fs::path& path, Span<const uint8_t> data, bool secret, std::string& error)
{
    const fs::path tmp{path + ".tmp"};
    std::FILE* file{fsbridge::fopen(tmp, "wb")};
    if (file == nullptr) {
        error = strprintf("cannot create %s", fs::PathToString(tmp));
        return false;
    }
    if (secret) {
        std::error_code ec;
        fs::permissions(tmp, fs::perms::owner_read | fs::perms::owner_write, ec);
    }
    const bool written{std::fwrite(data.data(), 1, data.size(), file) == data.size() && FileCommit(file)};
    std::fclose(file);
    if (!written || !RenameOver(tmp, path)) {
        error = strprintf("cannot write %s", fs::PathToString(path));
        std::error_code ec;
        fs::remove(tmp, ec);
        return false;
    }
    DirectoryCommit(path.parent_path());
    return true;
}

bool ReadWholeFile(const fs::path& path, size_t max_size, std::vector<uint8_t>& data)
{
    std::FILE* file{fsbridge::fopen(path, "rb")};
    if (file == nullptr) return false;
    data.clear();
    std::array<uint8_t, 4096> buffer;
    size_t n;
    while ((n = std::fread(buffer.data(), 1, buffer.size(), file)) > 0) {
        if (data.size() + n > max_size) {
            std::fclose(file);
            return false;
        }
        data.insert(data.end(), buffer.begin(), buffer.begin() + n);
    }
    const bool ok{std::ferror(file) == 0};
    std::fclose(file);
    return ok;
}

} // namespace

namespace keyfile {
std::array<uint8_t, 4> Checksum(Span<const uint8_t> data)
{
    std::array<uint8_t, CSHA256::OUTPUT_SIZE> hash;
    CSHA256().Write(data.data(), data.size()).Finalize(hash.data());
    return {hash[0], hash[1], hash[2], hash[3]};
}

std::optional<KeyFile> ParseKeyFile(Span<const uint8_t> data, std::string& error)
{
    const auto fail = [&](const char* why) {
        error = why;
        return std::nullopt;
    };
    if (data.size() < KEY_MAGIC.size() + 3 + 2 + 4 || !std::equal(KEY_MAGIC.begin(), KEY_MAGIC.end(), data.begin())) {
        return fail("not an attestation key file");
    }
    const auto check{Checksum(data.first(data.size() - 4))};
    if (!std::equal(check.begin(), check.end(), data.end() - 4)) return fail("checksum mismatch");
    if (!IsValidScheme(data[4])) return fail("unknown scheme");

    KeyFile key;
    key.scheme = static_cast<Scheme>(data[4]);
    key.xmss_height = data[5];
    const size_t seed_size{data[6]};
    size_t pos{7};
    if (pos + seed_size + 2 > data.size() - 4) return fail("truncated");
    key.seed.assign(data.begin() + pos, data.begin() + pos + seed_size);
    pos += seed_size;
    const size_t pubkey_size{size_t{data[pos]} | (size_t{data[pos + 1]} << 8)};
    pos += 2;
    if (pos + pubkey_size != data.size() - 4) return fail("truncated");
    key.pubkey.assign(data.begin() + pos, data.begin() + pos + pubkey_size);
    if (key.scheme == Scheme::XMSS ? (!xmss::IsSupportedHeight(key.xmss_height) || seed_size != xmss::SEED_SIZE ||
                                      xmss::HeightFromPubKey(key.pubkey) != key.xmss_height)
                                   : (seed_size != mldsa65::SEED_SIZE || key.pubkey.size() != mldsa65::PUBKEY_SIZE)) {
        return fail("inconsistent parameters");
    }
    return key;
}

std::array<uint8_t, JOURNAL_RECORD_SIZE> EncodeJournalRecord(const JournalRecord& record)
{
    std::array<uint8_t, JOURNAL_RECORD_SIZE> bytes;
    bytes[0] = record.type;
    WriteLE32(bytes.data() + 1, record.leaf);
    WriteLE32(bytes.data() + 5, static_cast<uint32_t>(record.height));
    std::copy(record.msg.begin(), record.msg.end(), bytes.begin() + 9);
    const auto check{Checksum(Span<const uint8_t>{bytes}.first(RECORD_BODY_SIZE))};
    std::copy(check.begin(), check.end(), bytes.begin() + RECORD_BODY_SIZE);
    return bytes;
}

Journal ParseJournal(Span<const uint8_t> data, const uint256& key_id)
{
    Journal journal;
    if (data.size() < JOURNAL_HEADER_SIZE || !std::equal(JOURNAL_MAGIC.begin(), JOURNAL_MAGIC.end(), data.begin()) ||
        !std::equal(key_id.begin(), key_id.end(), data.begin() + JOURNAL_MAGIC.size())) {
        return journal;
    }
    journal.state = JournalState::USABLE;
    size_t offset{JOURNAL_HEADER_SIZE};
    while (offset + RECORD_SIZE <= data.size()) {
        const Span<const uint8_t> record{data.subspan(offset, RECORD_SIZE)};
        const auto check{Checksum(record.first(RECORD_BODY_SIZE))};
        const uint8_t type{record[0]};
        if (!std::equal(check.begin(), check.end(), record.begin() + RECORD_BODY_SIZE) ||
            type < SigningKey::RECORD_ATTESTATION || type > SigningKey::RECORD_TYPE_LAST) {
            // A record is synced before its signature exists, so a record that was being
            // written never had one: that is a partial tail, or a whole last record that a
            // file system extended and did not fill. Anything else is damage to a record
            // that may have signed something, and dropping it would free its leaf.
            const bool is_last{offset + RECORD_SIZE == data.size()};
            const bool is_zero{std::ranges::all_of(record, [](uint8_t byte) { return byte == 0; })};
            if (!is_last || !is_zero) journal.state = JournalState::DAMAGED;
            break;
        }
        JournalRecord parsed;
        parsed.type = type;
        parsed.leaf = ReadLE32(record.data() + 1);
        parsed.height = static_cast<int32_t>(ReadLE32(record.data() + 5));
        std::copy(record.begin() + 9, record.begin() + RECORD_BODY_SIZE, parsed.msg.begin());
        journal.records.push_back(parsed);
        offset += RECORD_SIZE;
    }
    journal.valid_size = offset;
    return journal;
}
} // namespace keyfile

std::string SignErrorString(SignError error)
{
    switch (error) {
    case SignError::OK:
        return "ok";
    case SignError::NOT_COVERED:
        return "key does not cover this height";
    case SignError::CONFLICT:
        return "already signed a different message";
    case SignError::BELOW_FLOOR:
        return "height is below the restart floor";
    case SignError::NO_MANAGEMENT_LEAF:
        return "no usable management leaf";
    case SignError::UNSUPPORTED:
        return "not supported by this scheme";
    case SignError::IO_ERROR:
        return "journal write failed";
    case SignError::START_HEIGHT_MISMATCH:
        return "key is bound to another start height";
    case SignError::SELF_CHECK_FAILED:
        return "signature self-check failed";
    }
    return "unknown";
}

SigningKey::~SigningKey()
{
    LOCK(m_mutex);
    if (m_journal != nullptr) std::fclose(m_journal);
    if (m_tree != nullptr) std::fclose(m_tree);
}

std::optional<int> SigningKey::XmssHeight() const
{
    return m_scheme == Scheme::XMSS ? std::optional<int>{m_xmss_height} : std::nullopt;
}

std::unique_ptr<SigningKey> SigningKey::Generate(const fs::path& dir, Scheme scheme, int xmss_height, int threads,
                                                 std::string& error, const std::function<bool()>& interrupt)
{
    SecureVector seed(scheme == Scheme::XMSS ? xmss::SEED_SIZE : mldsa65::SEED_SIZE);
    for (size_t offset = 0; offset < seed.size(); offset += 32) {
        GetStrongRandBytes(Span<unsigned char>{seed.data() + offset, std::min<size_t>(32, seed.size() - offset)});
    }
    return Create(dir, scheme, xmss_height, seed, threads, error, interrupt);
}

std::unique_ptr<SigningKey> SigningKey::GenerateFromSeed(const fs::path& dir, Scheme scheme, int xmss_height,
                                                         Span<const uint8_t> seed, int threads, std::string& error,
                                                         const std::function<bool()>& interrupt)
{
    return Create(dir, scheme, xmss_height, seed, threads, error, interrupt);
}

std::unique_ptr<SigningKey> SigningKey::Create(const fs::path& dir, Scheme scheme, int xmss_height,
                                               Span<const uint8_t> seed, int threads, std::string& error,
                                               const std::function<bool()>& interrupt)
{
    if (scheme == Scheme::XMSS ? (!xmss::IsSupportedHeight(xmss_height) || seed.size() != xmss::SEED_SIZE)
                               : seed.size() != mldsa65::SEED_SIZE) {
        error = "invalid key parameters";
        return nullptr;
    }
    if (fs::exists(dir)) {
        error = strprintf("%s already exists", fs::PathToString(dir));
        return nullptr;
    }
    std::error_code ec;
    try {
        TryCreateDirectories(dir);
    } catch (const fs::filesystem_error&) {
        error = strprintf("cannot create %s", fs::PathToString(dir));
        return nullptr;
    }
    fs::permissions(dir, fs::perms::owner_all, ec);

    std::unique_ptr<SigningKey> key{new SigningKey()};
    key->m_dir = dir;
    key->m_scheme = scheme;
    key->m_xmss_height = scheme == Scheme::XMSS ? xmss_height : 0;
    key->m_seed.assign(seed.begin(), seed.end());

    bool ok{true};
    if (scheme == Scheme::XMSS) {
        ok = key->BuildTreeFile(threads, error, interrupt) && key->OpenTreeFile(error);
        if (ok) {
            std::array<uint8_t, xmss::HASH_SIZE> root;
            LOCK(key->m_mutex);
            ok = key->ReadNode(xmss_height, 0, root);
            if (ok) key->m_pubkey = xmss::MakePubKey(xmss_height, key->m_seed, root);
        }
    }
    ok = ok && key->DeriveKeys(error) && key->WriteKeyFile(error);
    if (ok) {
        LOCK(key->m_mutex);
        ok = key->CreateJournal(/*lost=*/false, error);
        key->m_floor = 0;
    }
    if (!ok) {
        if (error.empty()) error = "key generation failed";
        key.reset();
        fs::remove_all(dir, ec);
        return nullptr;
    }
    return key;
}

bool SigningKey::DeriveKeys(std::string& error)
{
    if (m_scheme == Scheme::MLDSA65) {
        std::vector<uint8_t> pubkey;
        if (!mldsa65::KeyGen(m_seed, pubkey, m_mldsa_seckey)) {
            error = "ML-DSA key derivation failed";
            return false;
        }
        if (!m_pubkey.empty() && m_pubkey != pubkey) {
            error = "key file does not match its seed";
            return false;
        }
        m_pubkey = std::move(pubkey);
    }
    if (!IsWellFormedPubKey(m_scheme, m_pubkey)) {
        error = "malformed public key";
        return false;
    }
    m_id = CAttestationKey{static_cast<uint8_t>(m_scheme), 0, m_pubkey}.GetId();
    return true;
}

bool SigningKey::WriteKeyFile(std::string& error) const
{
    SecureVector data;
    data.insert(data.end(), KEY_MAGIC.begin(), KEY_MAGIC.end());
    data.push_back(static_cast<uint8_t>(m_scheme));
    data.push_back(static_cast<uint8_t>(m_xmss_height));
    data.push_back(static_cast<uint8_t>(m_seed.size()));
    data.insert(data.end(), m_seed.begin(), m_seed.end());
    data.push_back(static_cast<uint8_t>(m_pubkey.size() & 0xff));
    data.push_back(static_cast<uint8_t>(m_pubkey.size() >> 8));
    data.insert(data.end(), m_pubkey.begin(), m_pubkey.end());
    const auto check{Checksum(data)};
    data.insert(data.end(), check.begin(), check.end());
    return WriteFileDurably(m_dir / KEY_FILE, data, /*secret=*/true, error);
}

bool SigningKey::BuildTreeFile(int threads, std::string& error, const std::function<bool()>& interrupt) const
{
    std::vector<uint8_t> nodes;
    if (!xmss::BuildTree(m_xmss_height, m_seed, threads, nodes, interrupt)) {
        error = "XMSS tree computation failed or was interrupted";
        return false;
    }
    return WriteFileDurably(m_dir / TREE_FILE, nodes, /*secret=*/false, error);
}

bool SigningKey::OpenTreeFile(std::string& error)
{
    LOCK(m_mutex);
    return OpenTreeFileLocked(error);
}

bool SigningKey::OpenTreeFileLocked(std::string& error)
{
    if (m_tree != nullptr) {
        std::fclose(m_tree);
        m_tree = nullptr;
    }
    const fs::path path{m_dir / TREE_FILE};
    std::error_code ec;
    const auto size{fs::file_size(path, ec)};
    if (ec || size != xmss::NodeCount(m_xmss_height) * xmss::HASH_SIZE) {
        error = "XMSS tree cache missing or of the wrong size";
        return false;
    }
    if (!m_pubkey.empty()) {
        // A node that is wrong anywhere in the file would make every signature whose path runs
        // through it fail after its leaf was already put on record. The root is the public
        // key's and every node hashes to its parent, or the file is computed again.
        std::vector<uint8_t> nodes;
        if (!ReadWholeFile(path, size, nodes) || nodes.size() != size ||
            !std::equal(nodes.end() - xmss::HASH_SIZE, nodes.end(), m_pubkey.begin() + xmss::OID_SIZE) ||
            !xmss::CheckTree(m_xmss_height, Span<const uint8_t>{m_pubkey}.subspan(xmss::OID_SIZE + xmss::HASH_SIZE), nodes)) {
            error = "XMSS tree cache is damaged or does not belong to this key";
            return false;
        }
    }
    m_tree = fsbridge::fopen(path, "rb");
    if (m_tree == nullptr) {
        error = "cannot open XMSS tree cache";
        return false;
    }
    return true;
}

bool SigningKey::ReadNode(int level, uint32_t index, Span<uint8_t> out) const
{
    if (m_tree == nullptr || out.size() != xmss::HASH_SIZE || level < 0 || level > m_xmss_height ||
        index >= (xmss::LeafCount(m_xmss_height) >> level)) {
        return false;
    }
    const uint64_t offset{xmss::NodeOffset(m_xmss_height, level, index) * xmss::HASH_SIZE};
    return std::fseek(m_tree, static_cast<long>(offset), SEEK_SET) == 0 &&
           std::fread(out.data(), 1, out.size(), m_tree) == out.size();
}

bool SigningKey::CreateJournal(bool lost, std::string& error)
{
    if (m_journal != nullptr) {
        std::fclose(m_journal);
        m_journal = nullptr;
    }
    std::vector<uint8_t> header(JOURNAL_MAGIC.begin(), JOURNAL_MAGIC.end());
    header.insert(header.end(), m_id.begin(), m_id.end());
    if (!WriteFileDurably(m_dir / JOURNAL_FILE, header, /*secret=*/false, error)) return false;
    m_journal = fsbridge::fopen(m_dir / JOURNAL_FILE, "rb+");
    if (m_journal == nullptr || std::fseek(m_journal, 0, SEEK_END) != 0) {
        error = "cannot open journal";
        return false;
    }
    m_leaf_msgs.clear();
    m_height_msgs.clear();
    m_journal_lost = false;
    m_start_height.reset();
    if (lost && !AppendRecord(RECORD_JOURNAL_LOST, NO_LEAF, -1, uint256{})) {
        error = "cannot write journal";
        return false;
    }
    return true;
}

void SigningKey::ApplyRecord(RecordType type, uint32_t leaf, int32_t height, const uint256& msg)
{
    switch (type) {
    case RECORD_ATTESTATION:
        m_height_msgs.emplace(height, msg);
        if (leaf != NO_LEAF) m_leaf_msgs.emplace(leaf, msg);
        break;
    case RECORD_MANAGEMENT:
        m_leaf_msgs.emplace(leaf, msg);
        break;
    case RECORD_JOURNAL_LOST:
        m_journal_lost = true;
        break;
    case RECORD_START_HEIGHT:
        if (!m_start_height) m_start_height = height;
        break;
    }
}

bool SigningKey::AppendRecord(RecordType type, uint32_t leaf, int32_t height, const uint256& msg)
{
    if (m_journal == nullptr) return false;
    const auto record{keyfile::EncodeJournalRecord({type, leaf, height, msg})};
    // The record must be on disk before anything is signed under it.
    if (std::fseek(m_journal, 0, SEEK_END) != 0 ||
        std::fwrite(record.data(), 1, record.size(), m_journal) != record.size() || !FileCommit(m_journal)) {
        return false;
    }
    ApplyRecord(type, leaf, height, msg);
    return true;
}

bool SigningKey::ReplayJournal(bool& usable, std::string& error)
{
    usable = false;
    std::vector<uint8_t> data;
    // 2^20 leaves at 45 bytes each, with room to spare
    if (!ReadWholeFile(m_dir / JOURNAL_FILE, size_t{64} << 20, data)) return true;
    const keyfile::Journal journal{keyfile::ParseJournal(data, m_id)};
    if (journal.state == keyfile::JournalState::NOT_OURS) return true;
    if (journal.state == keyfile::JournalState::DAMAGED) {
        error = "journal is damaged; refusing to sign with this key";
        return false;
    }
    m_leaf_msgs.clear();
    m_height_msgs.clear();
    m_journal_lost = false;
    m_start_height.reset();
    for (const auto& record : journal.records) {
        ApplyRecord(static_cast<RecordType>(record.type), record.leaf, record.height, record.msg);
    }
    const size_t offset{journal.valid_size};
    m_journal = fsbridge::fopen(m_dir / JOURNAL_FILE, "rb+");
    if (m_journal == nullptr) {
        error = "cannot open journal";
        return false;
    }
    if (offset != data.size() && (!TruncateFile(m_journal, offset) || !FileCommit(m_journal))) {
        error = "cannot repair journal";
        return false;
    }
    usable = true;
    return true;
}

std::unique_ptr<SigningKey> SigningKey::Load(const fs::path& dir, int threads, std::string& error)
{
    std::vector<uint8_t> raw;
    if (!ReadWholeFile(dir / KEY_FILE, 4096, raw)) {
        error = strprintf("cannot read %s", fs::PathToString(dir / KEY_FILE));
        return nullptr;
    }
    const SecureVector data(raw.begin(), raw.end());
    memory_cleanse(raw.data(), raw.size());
    std::string why;
    auto parsed{keyfile::ParseKeyFile(data, why)};
    if (!parsed) {
        error = strprintf("%s: %s", fs::PathToString(dir / KEY_FILE), why);
        return nullptr;
    }
    std::unique_ptr<SigningKey> key{new SigningKey()};
    key->m_dir = dir;
    key->m_scheme = parsed->scheme;
    key->m_xmss_height = parsed->xmss_height;
    key->m_seed = std::move(parsed->seed);
    key->m_pubkey = std::move(parsed->pubkey);
    if (!key->DeriveKeys(error)) return nullptr;

    if (key->m_scheme == Scheme::XMSS && !key->OpenTreeFile(error)) {
        LogPrintf("pqattest: %s for key %s, recomputing it\n", error, key->m_id.ToString());
        error.clear();
        if (!key->BuildTreeFile(threads, error, {}) || !key->OpenTreeFile(error)) return nullptr;
    }

    LOCK(key->m_mutex);
    bool usable{false};
    if (!key->ReplayJournal(usable, error)) return nullptr;
    if (!usable) {
        // No record of what this key signed. Keep whatever file is there for inspection.
        std::error_code ec;
        if (fs::exists(dir / JOURNAL_FILE)) fs::rename(dir / JOURNAL_FILE, dir / "journal.dat.unusable", ec);
        LogPrintf("pqattest: journal of key %s is missing or not its own; starting a new one. Management leaves are "
                  "disabled and no height at or below the synced tip will be attested.\n",
                  key->m_id.ToString());
        if (!key->CreateJournal(/*lost=*/true, error)) return nullptr;
    }
    return key;
}

void SigningKey::SetFloor(int height)
{
    LOCK(m_mutex);
    if (!m_floor || height > *m_floor) m_floor = height;
}

std::optional<int> SigningKey::Floor() const
{
    LOCK(m_mutex);
    return m_floor;
}

SignError SigningKey::SignRaw(std::optional<uint32_t> leaf, const uint256& msg, std::vector<uint8_t>& sig)
{
    bool ok{false};
    switch (m_scheme) {
    case Scheme::MLDSA65: {
        std::array<uint8_t, mldsa65::RND_SIZE> rnd;
        GetStrongRandBytes(rnd);
        ok = mldsa65::Sign(m_mldsa_seckey, HashBytes(msg), ContextBytes(), rnd, sig) &&
             mldsa65::Verify(m_pubkey, HashBytes(msg), ContextBytes(), sig);
        break;
    }
    case Scheme::XMSS: {
        if (!leaf) return SignError::UNSUPPORTED;
        const xmss::NodeReader reader{[this](int level, uint32_t index, Span<uint8_t> out)
                                          EXCLUSIVE_LOCKS_REQUIRED(m_mutex) { return ReadNode(level, index, out); }};
        const auto sign = [&]() EXCLUSIVE_LOCKS_REQUIRED(m_mutex) {
            return xmss::Sign(m_xmss_height, m_seed, reader, *leaf, HashBytes(msg), sig) &&
                   xmss::LeafIndex(sig) == *leaf && xmss::Verify(m_pubkey, HashBytes(msg), sig);
        };
        ok = sign();
        if (!ok) {
            // The leaf is on record for this message and stays so. What went wrong since the
            // file was checked at load is the file: compute it again and sign the same message
            // with the same leaf.
            LogPrintf("pqattest: signature of key %s failed its self-check; recomputing the XMSS tree\n", m_id.ToString());
            std::string error;
            if (m_tree != nullptr) {
                std::fclose(m_tree);
                m_tree = nullptr;
            }
            ok = BuildTreeFile(DefaultKeyThreads(), error, {}) && OpenTreeFileLocked(error) && sign();
            if (!ok) LogPrintf("pqattest: key %s still cannot sign: %s\n", m_id.ToString(), error);
        }
        break;
    }
    }
    if (!ok) {
        sig.clear();
        return SignError::SELF_CHECK_FAILED;
    }
    return SignError::OK;
}

SignError SigningKey::SignAttestation(const CAttestationKey& registered, const uint256& chain_id, int32_t height,
                                      const uint256& block_hash, std::vector<uint8_t>& sig)
{
    sig.clear();
    if (registered.GetId() != m_id || !registered.CoversHeights(height, height)) return SignError::NOT_COVERED;
    const uint256 msg{AttestationHash(chain_id, height, block_hash)};
    const std::optional<uint32_t> leaf{registered.LeafForHeight(height)};
    if (m_scheme == Scheme::XMSS && !leaf) return SignError::NOT_COVERED;

    LOCK(m_mutex);
    if (m_scheme == Scheme::XMSS) {
        if (const SignError bound{BindStartHeightLocked(registered.StartHeight())}; bound != SignError::OK)
            return bound;
    }
    const auto by_height{m_height_msgs.find(height)};
    if (by_height != m_height_msgs.end() && by_height->second != msg) return SignError::CONFLICT;
    if (leaf) {
        const auto by_leaf{m_leaf_msgs.find(*leaf)};
        if (by_leaf != m_leaf_msgs.end() && by_leaf->second != msg) return SignError::CONFLICT;
    }
    if (by_height == m_height_msgs.end()) {
        // Nothing on record for this height: it is new, unless the record was lost.
        if (!m_floor || height < *m_floor) return SignError::BELOW_FLOOR;
        if (!AppendRecord(RECORD_ATTESTATION, leaf.value_or(NO_LEAF), height, msg)) return SignError::IO_ERROR;
    }
    return SignRaw(leaf, msg, sig);
}

std::optional<uint256> SigningKey::AttestedMessage(int32_t height) const
{
    LOCK(m_mutex);
    const auto it{m_height_msgs.find(height)};
    return it == m_height_msgs.end() ? std::nullopt : std::make_optional(it->second);
}

std::optional<int32_t> SigningKey::BoundStartHeight() const
{
    LOCK(m_mutex);
    return m_start_height;
}

SignError SigningKey::BindStartHeightLocked(int32_t start_height)
{
    if (m_scheme != Scheme::XMSS) return SignError::OK;
    if (m_start_height) return *m_start_height == start_height ? SignError::OK : SignError::START_HEIGHT_MISMATCH;
    return AppendRecord(RECORD_START_HEIGHT, NO_LEAF, start_height, uint256{}) ? SignError::OK : SignError::IO_ERROR;
}

SignError SigningKey::BindStartHeight(int32_t start_height)
{
    LOCK(m_mutex);
    return BindStartHeightLocked(start_height);
}

bool SigningKey::HasManagementRecord(const uint256& msg_hash) const
{
    LOCK(m_mutex);
    return std::ranges::any_of(m_leaf_msgs, [&](const auto& entry) {
        return entry.first < XMSS_MANAGEMENT_LEAVES && entry.second == msg_hash;
    });
}

void SigningKey::DisableManagement()
{
    LOCK(m_mutex);
    if (!m_journal_lost && !AppendRecord(RECORD_JOURNAL_LOST, NO_LEAF, -1, uint256{})) m_journal_lost = true;
}

SignError SigningKey::SignManagement(const uint256& msg_hash, std::vector<uint8_t>& sig)
{
    sig.clear();
    LOCK(m_mutex);
    if (m_scheme != Scheme::XMSS) return SignRaw(std::nullopt, msg_hash, sig);

    std::optional<uint32_t> leaf;
    for (uint32_t i = 0; i < XMSS_MANAGEMENT_LEAVES; ++i) {
        const auto used{m_leaf_msgs.find(i)};
        if (used != m_leaf_msgs.end() && used->second == msg_hash) {
            // Deterministic: the same message under the same leaf is the same signature.
            return SignRaw(i, msg_hash, sig);
        }
        if (used == m_leaf_msgs.end() && !leaf) leaf = i;
    }
    // After a journal loss nobody knows which management leaves were used.
    if (m_journal_lost || !leaf) return SignError::NO_MANAGEMENT_LEAF;
    if (!AppendRecord(RECORD_MANAGEMENT, *leaf, -1, msg_hash)) return SignError::IO_ERROR;
    return SignRaw(leaf, msg_hash, sig);
}

SignError SigningKey::SignDomain(const uint256& sign_hash, std::vector<uint8_t>& sig)
{
    sig.clear();
    if (m_scheme != Scheme::MLDSA65) return SignError::UNSUPPORTED;
    LOCK(m_mutex);
    return SignRaw(std::nullopt, sign_hash, sig);
}

SigningKey::Info SigningKey::GetInfo() const
{
    LOCK(m_mutex);
    Info info;
    info.attested_heights = m_height_msgs.size();
    if (!m_height_msgs.empty()) info.highest_attested_height = m_height_msgs.rbegin()->first;
    info.management_leaves_used = std::ranges::count_if(m_leaf_msgs, [](const auto& entry) {
        return entry.first < XMSS_MANAGEMENT_LEAVES;
    });
    info.journal_lost = m_journal_lost;
    info.floor = m_floor;
    return info;
}

int DefaultKeyThreads() { return std::clamp<int>(static_cast<int>(std::thread::hardware_concurrency()), 1, 4); }

std::vector<std::string> KeyStore::LoadAll(int threads)
{
    std::vector<std::string> errors;
    std::error_code ec;
    if (!fs::is_directory(m_dir, ec)) return errors;
    LOCK(m_mutex);
    for (const auto& entry : fs::directory_iterator(m_dir, ec)) {
        if (!entry.is_directory(ec) || fs::PathToString(entry.path().filename()).starts_with("tmp-")) continue;
        std::string error;
        std::shared_ptr<SigningKey> key{SigningKey::Load(entry.path(), threads, error)};
        if (!key) {
            errors.push_back(error);
            continue;
        }
        // A copy of a key's directory under another name is a second journal for one key.
        if (fs::PathToString(entry.path().filename()) != key->GetId().ToString() || m_keys.count(key->GetId()) != 0) {
            errors.push_back(
                strprintf("%s: not the directory of key %s", fs::PathToString(entry.path()), key->GetId().ToString()));
            continue;
        }
        m_keys.emplace(key->GetId(), std::move(key));
    }
    return errors;
}

std::shared_ptr<SigningKey> KeyStore::Generate(Scheme scheme, int xmss_height, int threads, std::string& error,
                                               const std::function<bool()>& interrupt)
{
    std::error_code ec;
    try {
        TryCreateDirectories(m_dir);
    } catch (const fs::filesystem_error&) {
        error = strprintf("cannot create %s", fs::PathToString(m_dir));
        return nullptr;
    }
    fs::permissions(m_dir, fs::perms::owner_all, ec);
    const fs::path tmp{m_dir / fs::u8path("tmp-" + GetRandHash().ToString().substr(0, 16))};
    uint256 id;
    {
        // The directory is named after the key, which is known once it exists.
        const auto generated{SigningKey::Generate(tmp, scheme, xmss_height, threads, error, interrupt)};
        if (!generated) return nullptr;
        id = generated->GetId();
    }
    const fs::path final_dir{m_dir / fs::u8path(id.ToString())};
    fs::rename(tmp, final_dir, ec);
    if (ec) {
        error = strprintf("cannot move key into %s", fs::PathToString(final_dir));
        fs::remove_all(tmp, ec);
        return nullptr;
    }
    DirectoryCommit(m_dir);
    std::shared_ptr<SigningKey> key{SigningKey::Load(final_dir, threads, error)};
    if (!key) return nullptr;
    // Made in this process: there is no earlier life in which it could have signed anything.
    key->SetFloor(0);
    LOCK(m_mutex);
    m_keys.emplace(id, key);
    return key;
}

SignError KeyStore::SignAttestation(SigningKey& key, const CAttestationKey& registered, const uint256& chain_id,
                                    int32_t height, const uint256& block_hash, std::vector<uint8_t>& sig)
{
    const uint256 msg{AttestationHash(chain_id, height, block_hash)};
    // Held across the signature, so that two keys cannot pass each other
    LOCK(m_mutex);
    for (const auto& [_, other] : m_keys) {
        if (const auto attested{other->AttestedMessage(height)}; attested && *attested != msg) {
            sig.clear();
            return SignError::CONFLICT;
        }
    }
    return key.SignAttestation(registered, chain_id, height, block_hash, sig);
}

std::shared_ptr<SigningKey> KeyStore::Get(const uint256& key_id) const
{
    LOCK(m_mutex);
    const auto it{m_keys.find(key_id)};
    return it == m_keys.end() ? nullptr : it->second;
}

std::vector<std::shared_ptr<SigningKey>> KeyStore::All() const
{
    LOCK(m_mutex);
    std::vector<std::shared_ptr<SigningKey>> keys;
    keys.reserve(m_keys.size());
    for (const auto& [_, key] : m_keys)
        keys.push_back(key);
    return keys;
}

} // namespace pqattest

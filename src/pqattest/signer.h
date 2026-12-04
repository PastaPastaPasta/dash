// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_SIGNER_H
#define BITCOIN_PQATTEST_SIGNER_H

#include <sync.h>
#include <uint256.h>

#include <chrono>
#include <functional>
#include <optional>
#include <string>

class CActiveMasternodeManager;
class CBlockIndex;
class ChainstateManager;
struct MessageProcessingResult;

namespace pqattest {
class KeyStore;
class Manager;

//! Outbound peers that must have announced this node's tip before a key gets its restart floor
inline constexpr int DEFAULT_FLOOR_PEERS{2};
//! How often Signer::Heartbeat() is called when no block is
inline constexpr std::chrono::seconds HEARTBEAT_INTERVAL{5};

/** The signer's side of ChainLock certificates: attests the blocks the
 *  ChainLock signer found safe, for every seat of the block's attestation
 *  quorum whose registered key is in this node's keystore.
 *
 *  It also decides when a key may attest at all. A key's journal says what
 *  this process attested with it. What the key attested that the journal
 *  does not say (a journal restored from a copy, a process resumed from a
 *  snapshot) lies at or below the height the network had reached, so the key
 *  attests nothing new below a floor above that height, and gets its floor
 *  only when this node can say what that height is: its tip is recent, and
 *  peers it chose itself say the same tip. */
class Signer
{
public:
    //! How many outbound peers have announced, as their best block, `tip` or one of the
    //! `depth` blocks below it on the same chain
    using PeerCount = std::function<int(const CBlockIndex& tip, int depth)>;

private:
    const ChainstateManager& m_chainman;
    const CActiveMasternodeManager& m_nodeman;
    Manager& m_manager;
    KeyStore& m_keystore;
    const int m_floor_peers;
    //! Relays what the manager accepted (set once the peer manager exists)
    std::function<void(MessageProcessingResult&&)> m_relay;
    PeerCount m_peer_count;

    Mutex m_mutex;
    int m_last_height GUARDED_BY(m_mutex){-1};
    uint256 m_last_hash GUARDED_BY(m_mutex);
    std::string m_last_status GUARDED_BY(m_mutex){"idle"};
    int m_status_height GUARDED_BY(m_mutex){-1};
    //! The clock at the last Heartbeat()
    std::optional<std::chrono::seconds> m_last_look GUARDED_BY(m_mutex);

    //! The first height a key attests that this process has not used before, once this node
    //! can say where the network is; otherwise `why_not` says what it waits for
    [[nodiscard]] std::optional<int> RestartFloor(const CBlockIndex& tip, std::string& why_not) const;

public:
    Signer(const ChainstateManager& chainman, const CActiveMasternodeManager& nodeman, Manager& manager,
           KeyStore& keystore, int floor_peers) :
        m_chainman{chainman},
        m_nodeman{nodeman},
        m_manager{manager},
        m_keystore{keystore},
        m_floor_peers{floor_peers}
    {
    }

    void SetRelay(std::function<void(MessageProcessingResult&&)> relay) { m_relay = std::move(relay); }
    void SetPeerCount(PeerCount peer_count) { m_peer_count = std::move(peer_count); }

    /** Called every few seconds, and with every block. If the clock moved by more than a
     *  cycle of blocks between two calls, this process was not running in between (a
     *  suspended machine, a restored snapshot) or its clock was set: either way what its keys
     *  attested in that time is not what it remembers, and every key loses its floor and waits
     *  for a new one, as after a restart. Returns whether that happened. */
    bool Heartbeat() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Attests `tip`. The caller has established that the block is safe to
     *  lock. Does nothing if no key of this node is in the quorum or the block
     *  is attested already. */
    void Attest(const CBlockIndex& tip) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Why the last attestation attempt ended as it did, for RPC. */
    [[nodiscard]] std::string LastStatus() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! Height of the tip LastStatus() is about, -1 before the first
    [[nodiscard]] int StatusHeight() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
};

} // namespace pqattest

#endif // BITCOIN_PQATTEST_SIGNER_H

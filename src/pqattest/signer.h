// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_SIGNER_H
#define BITCOIN_PQATTEST_SIGNER_H

#include <sync.h>
#include <uint256.h>
#include <util/time.h>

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

/** What the signer is told by the peers this node chose: PeerManager::OutboundWitness. */
struct PeerWitness {
    //! Outbound peers heard from in the last seconds
    int live{0};
    //! Of those, how many have announced the asked-for tip or one of the blocks just below it
    int at_tip{0};
    //! Median of their clocks less this node's clock, in seconds; positive: this node is behind
    std::optional<std::chrono::seconds> clock_offset;
    //! How many of them say what this node's clock is now, and the same median over those
    //! alone (PeerManager::OutboundWitness::fresh)
    int fresh{0};
    std::optional<std::chrono::seconds> fresh_clock_offset;
    std::optional<std::chrono::seconds> fresh_clock_offset_upper;
};

/** One look of Signer::Heartbeat() at this node's clock and at what its peers say of it. */
struct ClockLook {
    //! By this node's clock: the time since the look before this one
    std::chrono::seconds gap{0};
    //! Whether enough outbound peers answer, or none are asked
    bool witnessed{false};
    //! By this node's clock: the time since the last look that was witnessed, if this one is
    std::chrono::seconds unwitnessed{0};
    //! By how much enough outbound peers find this node's clock behind theirs, if enough say:
    //! the lower of the two middle readings, and the upper
    std::optional<std::chrono::seconds> behind;
    std::optional<std::chrono::seconds> behind_upper;
};

enum class ClockVerdict {
    KEEP,        //!< nothing says that this process is not the one its journals belong to
    HOLD,        //!< nobody outside says anything: floors stay, and no new height is attested
    GAP,         //!< the clock moved by more than a cycle between two looks
    UNWITNESSED, //!< the clock moved by more than a cycle with nobody to say how
    BEHIND,      //!< the peers find the clock further behind than they did
};

/** Whether keys keep their restart floors after this look.
 *
 *  `allowed` is how far behind its peers this node's clock is known to be: what floors were
 *  last given up for, less what the peers have found it to have caught up since. It is less
 *  than nothing for a clock that runs ahead. A clock that is as wrong as before says nothing
 *  new: a node whose clock is wrong and stays wrong gives its floors up once, not every time
 *  it connects to a peer. A snapshot that is resumed is behind by its age on top of that,
 *  and so is a clock that is set back.
 *
 *  Either way it takes more than half of the peers that say: floors are given up for the
 *  lower middle reading, and the allowance shrinks to the upper one. One peer of two whose
 *  own clock is slow does not lower the allowance, for the next peer to be found ahead of. */
[[nodiscard]] ClockVerdict JudgeClock(const ClockLook& look, std::chrono::seconds cycle_time,
                                      std::chrono::seconds tolerance, std::chrono::seconds& allowed);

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
 *  peers it chose itself say the same tip.
 *
 *  Nothing inside the process says whether it is the process its journal
 *  belongs to: a machine resumed from a snapshot has the snapshot's memory,
 *  disk and clocks, all of them consistent with each other. What tells is
 *  outside: the peers this node chose. So a key keeps its floor only while
 *  enough of those peers are heard from, without a gap that this node's own
 *  clock would have to vouch for, and while the clocks of the peers it newly
 *  connects to do not say that its clock is behind. Without them it attests
 *  no height it has no record of. */
class Signer
{
public:
    //! What the outbound peers say; `at_tip` is counted for `tip` and the `depth` blocks below
    //! it if `tip` is given, `fresh` for the peers connected to after `since`
    using Witness = std::function<PeerWitness(const CBlockIndex* tip, int depth, SteadyClock::time_point since)>;

private:
    const ChainstateManager& m_chainman;
    const CActiveMasternodeManager& m_nodeman;
    Manager& m_manager;
    KeyStore& m_keystore;
    const int m_floor_peers;
    //! Relays what the manager accepted (set once the peer manager exists)
    std::function<void(MessageProcessingResult&&)> m_relay;
    Witness m_witness;
    //! Asks the outbound peers for a sign of life
    std::function<void()> m_ping_peers;

    Mutex m_mutex;
    int m_last_height GUARDED_BY(m_mutex){-1};
    uint256 m_last_hash GUARDED_BY(m_mutex);
    std::string m_last_status GUARDED_BY(m_mutex){"idle"};
    int m_status_height GUARDED_BY(m_mutex){-1};
    //! The clock at the last Heartbeat()
    std::optional<std::chrono::seconds> m_last_look GUARDED_BY(m_mutex);
    //! The clock at the last Heartbeat() that found enough live outbound peers
    std::optional<std::chrono::seconds> m_last_witnessed GUARDED_BY(m_mutex);
    //! Floors were last given up for what the peers' clocks said at this time: the peers
    //! connected to before it have had their say
    SteadyClock::time_point m_offset_judged GUARDED_BY(m_mutex){};
    //! How far behind its peers this node's clock is known to be: see JudgeClock()
    std::chrono::seconds m_offset_allowed GUARDED_BY(m_mutex){0};
    //! Why no key attests a new height at the moment, if the lack of a witness is the reason
    std::string m_witness_hold GUARDED_BY(m_mutex);
    PeerWitness m_last_witness GUARDED_BY(m_mutex);

    //! The first height a key attests that this process has not used before, once this node
    //! can say where the network is; otherwise `why_not` says what it waits for
    [[nodiscard]] std::optional<int> RestartFloor(const CBlockIndex& tip, std::string& why_not) const;
    //! How far this node's clock may be behind its peers' before its keys give up their floors
    [[nodiscard]] std::chrono::seconds ClockTolerance() const;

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
    void SetWitness(Witness witness, std::function<void()> ping_peers)
    {
        m_witness = std::move(witness);
        m_ping_peers = std::move(ping_peers);
    }

    /** Called every few seconds, and with every block. Every key loses its floor and waits for
     *  a new one, as after a restart, if what its process remembers may not be what the key
     *  did:
     *  - this node's clock moved forward by more than a cycle of blocks between two calls: the
     *    process was not running in between (a suspended machine) or its clock was set;
     *  - it moved forward by that much between two calls that found -pqclfloorpeers live
     *    outbound peers: for the time in between, in which the clock may have been slewed any
     *    distance in steps too small to show, the process has its own word alone;
     *  - the clocks of at least that many outbound peers are ahead of this node's by more than
     *    ClockTolerance() beyond what they were known to be: this may be a process resumed
     *    from a snapshot, whose clock is the snapshot's and is being slewed, which never shows
     *    a gap.
     *  With fewer live outbound peers than -pqclfloorpeers there is no witness: floors stay
     *  for now, and no new height is attested until there is one (Attest).
     *  While the deployment is not in force nothing is attested and no peer is asked.
     *  Returns whether floors were given up. */
    bool Heartbeat() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Attests `tip`. The caller has established that the block is safe to
     *  lock. Does nothing if no key of this node is in the quorum or the block
     *  is attested already. */
    void Attest(const CBlockIndex& tip) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Why the last attestation attempt ended as it did, for RPC. */
    [[nodiscard]] std::string LastStatus() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! Height of the tip LastStatus() is about, -1 before the first
    [[nodiscard]] int StatusHeight() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! What the outbound peers said at the last Heartbeat()
    [[nodiscard]] PeerWitness LastWitness() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
};

} // namespace pqattest

#endif // BITCOIN_PQATTEST_SIGNER_H

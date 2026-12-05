// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_SIGNER_H
#define BITCOIN_PQATTEST_SIGNER_H

#include <sync.h>
#include <uint256.h>
#include <util/time.h>

#include <chrono>
#include <cstdint>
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
//! How long connections made before the clock jumped are given to answer after it
inline constexpr std::chrono::seconds CLOCK_JUMP_PATIENCE{15};

/** What the signer asks of the peers this node chose. */
struct WitnessQuery {
    //! PeerWitness::at_tip is counted for this block and the `depth` blocks below it
    const CBlockIndex* tip{nullptr};
    int depth{0};
    //! PeerWitness::fresh: under a mock time, the peers connected to after this
    SteadyClock::time_point since{};
    //! PeerWitness::before and stayed: the peers connected to before `made_before`, and of
    //! those the ones heard from after `heard_after`
    SteadyClock::time_point made_before{};
    SteadyClock::time_point heard_after{SteadyClock::time_point::max()};
    //! PeerWitness::after: the peers connected to after this
    SteadyClock::time_point made_after{SteadyClock::time_point::max()};
};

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
    //! How many of them this node was connected to before a moment it names, and how many of
    //! those it has heard from after another (WitnessQuery)
    int before{0};
    int stayed{0};
    //! How many of them it connected to after a moment it names, and the two middle readings
    //! of their clocks less this node's
    int after{0};
    std::optional<std::chrono::seconds> after_clock_offset;
    std::optional<std::chrono::seconds> after_clock_offset_upper;
};

/** One look of Signer::Heartbeat() at this node's clock and at what its peers say of it. */
struct ClockLook {
    //! By this node's clock: the time since the look before this one
    std::chrono::seconds gap{0};
    //! What this node's clock was set by since the look before this one: `gap` less the time
    //! between the two by the clock that cannot be set. Nothing under a mock time.
    std::chrono::milliseconds set{0};
    //! When this look is, by the clock that cannot be set
    SteadyClock::time_point at{};
    //! Whether a jump of the clock can be seen through: outbound peers are asked, and the
    //! clock runs (under a mock time it is where a test puts it)
    bool sees{false};
    //! Whether enough outbound peers answer, or none are asked
    bool witnessed{false};
    //! For a jump of the clock that nobody has seen through yet (ClockState::unseen), or else
    //! for one that this look may find: whether this node has enough outbound peers it was
    //! connected to before it, and whether enough of them have answered after it
    bool can_see{false};
    bool seen{false};
    //! For such a jump: by how much enough outbound peers that this node connected to after
    //! it find its clock behind theirs, the lower and the upper of the two middle readings
    std::optional<std::chrono::seconds> after;
    std::optional<std::chrono::seconds> after_upper;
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
    PENDING,     //!< the clock jumped, and nobody has said yet what that was: as HOLD
    GAP,         //!< more than a cycle between two looks, and nobody saw through it
    UNWITNESSED, //!< the process ran for more than a cycle with nobody to say that it did
    BEHIND,      //!< the peers find the clock further behind than it is known to be
};

/** What the signer knows of this node's clock from one look to the next. */
struct ClockState {
    //! How far behind its peers this node's clock is known to be: what floors were last given
    //! up for, less what the clock was set forward by since and what the peers have found it
    //! to have caught up. Less than nothing for a clock that runs ahead.
    std::chrono::milliseconds allowed{0};
    //! The look before, by the clock that cannot be set
    SteadyClock::time_point looked{};
    //! A jump of the clock (set by more than the tolerance, or more than a cycle between two
    //! looks) that nobody has seen through yet
    struct Unseen {
        SteadyClock::time_point before; //!< the look before it
        SteadyClock::time_point since;  //!< the look that found it
        //! The longest time between two looks, without what the clock was set by
        std::chrono::seconds ran{0};
        std::chrono::milliseconds set{0}; //!< what the clock was set by, in all
    };
    std::optional<Unseen> unseen;
};

/** Whether keys keep their restart floors after this look.
 *
 *  A process cannot tell from its own clocks whether it ran on or was resumed from a
 *  snapshot, and its clock is whatever its time source says. Two things outside it tell:
 *
 *  - The peers' clocks. `allowed` moves with every setting of this node's clock, by as much:
 *    what its peers are expected to read after it. A snapshot that is resumed is behind by
 *    its age on top of that, whether its clock stands, is slewed or was set right (it is
 *    then ahead of an allowance that went back by its age). A clock that is as wrong as
 *    before says nothing new: a node whose clock is wrong and stays wrong gives its floors
 *    up once. It takes more than half of the peers that say: floors are given up for the
 *    lower middle reading, and the allowance shrinks to the upper one.
 *
 *  - A connection carries what both ends have sent on it. One that was made before the
 *    clock jumped and brings a message after is a connection of a process that ran through
 *    the jump: a snapshot's connections are those of its earlier self, which has used them
 *    since, and nothing arrives on them.
 *
 *  A jump (the clock set by more than `tolerance`, or more than a cycle between two looks)
 *  leaves the peers that are there for a while unable to say either: they may be a
 *  snapshot's. Until somebody can, nothing new is attested (PENDING). Enough connections of
 *  before that answer after settle it at once: floors stay. Otherwise, for a clock that was
 *  set, enough peers that the node connects to afterwards do, by their clocks: floors stay
 *  if more than half of them find the clock where the setting must have left it, and go if
 *  more than half find it behind that. (A node drops its connections itself when its clock
 *  is set forward by more than their timeout.) A process that did not run for more than a
 *  cycle by the clock that cannot be set has nothing but its connections of before to say
 *  that it was held up and not resumed: if they do not in `patience`, or there are none,
 *  floors go.
 *
 *  What the clock is slewed by does not show in `ClockLook::set` (both clocks are slewed)
 *  and is found by the peers a node connects to afterwards. */
[[nodiscard]] ClockVerdict JudgeClock(const ClockLook& look, std::chrono::seconds cycle_time,
                                      std::chrono::seconds tolerance, std::chrono::seconds patience,
                                      ClockState& state);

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
    //! What the outbound peers say
    using Witness = std::function<PeerWitness(const WitnessQuery&)>;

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
    //! The clock at the last Heartbeat(), and whether it was a mock time
    std::optional<std::chrono::milliseconds> m_last_look GUARDED_BY(m_mutex);
    bool m_last_look_mock GUARDED_BY(m_mutex){false};
    //! The clock at the last Heartbeat() that found enough live outbound peers, moved along
    //! with every setting of the clock since
    std::optional<std::chrono::milliseconds> m_last_witnessed GUARDED_BY(m_mutex);
    //! Floors were last given up for what the peers' clocks said at this time: under a mock
    //! time the peers connected to before it have had their say
    SteadyClock::time_point m_offset_judged GUARDED_BY(m_mutex){};
    //! See JudgeClock()
    ClockState m_clock GUARDED_BY(m_mutex);
    //! Counts Heartbeat()s: one that finds another to have looked while it asked the peers
    //! leaves it at that
    uint64_t m_looks GUARDED_BY(m_mutex){0};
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
     *  - the process did not run for more than a cycle of blocks between two calls, and
     *    -pqclfloorpeers outbound peers it was connected to before have not answered since: a
     *    process that was resumed from a snapshot has none;
     *  - it ran for more than a cycle of blocks between two calls that found -pqclfloorpeers
     *    live outbound peers: for the time in between, in which the clock may have been slewed
     *    any distance, the process has its own word alone;
     *  - the clocks of at least that many outbound peers are ahead of this node's by more than
     *    ClockTolerance() beyond what they are known to be, which moves with every setting of
     *    this node's clock: this may be a process resumed from a snapshot, whose clock is the
     *    snapshot's or was set right.
     *  With fewer live outbound peers than -pqclfloorpeers there is no witness: floors stay
     *  for now, and no new height is attested until there is one (Attest). The same after a
     *  jump of the clock, until the peers have said what it was (JudgeClock).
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
    //! Why no key attests a new height at the moment, if peers that do not answer are the
    //! reason; empty otherwise
    [[nodiscard]] std::string WitnessHold() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
};

} // namespace pqattest

#endif // BITCOIN_PQATTEST_SIGNER_H

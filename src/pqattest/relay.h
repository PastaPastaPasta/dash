// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_RELAY_H
#define BITCOIN_PQATTEST_RELAY_H

#include <net_types.h>
#include <netaddress.h>

#include <chrono>
#include <cstddef>
#include <map>
#include <utility>

namespace pqattest {

/** Which peers let requests for attestations and certificates run out, and how often.
 *
 *  The ids of these objects follow from the block alone, so a peer can announce them before
 *  they exist and not answer. A peer that does so on `limit` occasions within `window` is
 *  asked last until the window is over. It is counted by its address, so that connecting
 *  again does not start it afresh, and so that its connections count together. An address
 *  that does not say who connects (one that is not routable: a local network, a test) is
 *  counted by connection.
 *
 *  Requests that run out within one request interval of each other are one occasion: the
 *  attestations of a block are asked of a peer together, and after a stall of this node the
 *  requests to every peer run out together. */
class ExpiredRequests
{
public:
    using Key = std::pair<CNetAddr, NodeId>;

private:
    struct Count {
        int occasions{0};
        std::chrono::microseconds since{0};
        std::chrono::microseconds last{0};
    };
    const int m_limit;
    const std::chrono::microseconds m_window;
    const size_t m_max_addresses;
    std::map<Key, Count> m_counts;

    [[nodiscard]] bool Over(const Count& count, std::chrono::microseconds now) const
    {
        return now - count.since > m_window;
    }

public:
    ExpiredRequests(int limit, std::chrono::microseconds window, size_t max_addresses = 4096) :
        m_limit{limit},
        m_window{window},
        m_max_addresses{max_addresses}
    {
    }

    [[nodiscard]] static Key KeyFor(const CNetAddr& addr, NodeId id)
    {
        return {addr, addr.IsRoutable() ? NodeId{-1} : id};
    }

    /** A request to this peer ran out. Returns whether that made it a peer that is asked last. */
    bool Expired(const Key& key, std::chrono::microseconds now, std::chrono::microseconds interval)
    {
        if (m_counts.size() >= m_max_addresses && !m_counts.count(key)) {
            std::erase_if(m_counts, [&](const auto& entry) { return Over(entry.second, now); });
            // Whoever has this many addresses to let requests run out from is not held up by a table
            if (m_counts.size() >= m_max_addresses) m_counts.erase(m_counts.begin());
        }
        Count& count{m_counts[key]};
        if (count.occasions == 0 || Over(count, now)) {
            count.occasions = 0;
            count.since = now;
        } else if (now - count.last < interval) {
            return false;
        }
        count.last = now;
        return ++count.occasions == m_limit;
    }

    [[nodiscard]] bool AskedLast(const Key& key, std::chrono::microseconds now) const
    {
        const auto it{m_counts.find(key)};
        return it != m_counts.end() && it->second.occasions >= m_limit && !Over(it->second, now);
    }

    /** A connection is gone. What was counted for it alone goes with it. */
    void Disconnected(const Key& key)
    {
        if (key.second != NodeId{-1}) m_counts.erase(key);
    }

    [[nodiscard]] size_t Size() const { return m_counts.size(); }
};

} // namespace pqattest

#endif // BITCOIN_PQATTEST_RELAY_H

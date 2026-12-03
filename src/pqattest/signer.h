// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQATTEST_SIGNER_H
#define BITCOIN_PQATTEST_SIGNER_H

#include <sync.h>
#include <uint256.h>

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

/** The signer's side of ChainLock certificates: attests the blocks the
 *  ChainLock signer found safe, for every seat of the block's attestation
 *  quorum whose registered key is in this node's keystore. */
class Signer
{
    const ChainstateManager& m_chainman;
    const CActiveMasternodeManager& m_nodeman;
    Manager& m_manager;
    KeyStore& m_keystore;
    //! Relays what the manager accepted (set once the peer manager exists)
    std::function<void(MessageProcessingResult&&)> m_relay;

    Mutex m_mutex;
    int m_last_height GUARDED_BY(m_mutex){-1};
    uint256 m_last_hash GUARDED_BY(m_mutex);
    std::string m_last_status GUARDED_BY(m_mutex){"idle"};

    //! The first height a key attests that this process has not used before, once the tip is
    //! recent enough to say
    [[nodiscard]] std::optional<int> RestartFloor(const CBlockIndex& tip) const;

public:
    Signer(const ChainstateManager& chainman, const CActiveMasternodeManager& nodeman, Manager& manager,
           KeyStore& keystore) :
        m_chainman{chainman},
        m_nodeman{nodeman},
        m_manager{manager},
        m_keystore{keystore}
    {
    }

    void SetRelay(std::function<void(MessageProcessingResult&&)> relay) { m_relay = std::move(relay); }

    /** Attests `tip`. The caller has established that the block is safe to
     *  lock. Does nothing if no key of this node is in the quorum or the block
     *  is attested already. */
    void Attest(const CBlockIndex& tip) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Why the last attestation attempt ended as it did, for RPC. */
    [[nodiscard]] std::string LastStatus() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
};

} // namespace pqattest

#endif // BITCOIN_PQATTEST_SIGNER_H

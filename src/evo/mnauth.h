// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_MNAUTH_H
#define BITCOIN_EVO_MNAUTH_H

#include <bls/bls.h>
#include <msg_result.h>

#include <protocol.h>
#include <serialize.h>
#include <tvrf/opkey.h>
#include <uint256.h>

#include <string_view>

class CActiveMasternodeManager;
class CBlockIndex;
class CConnman;
class DataStream;
class CDeterministicMNList;
class CDeterministicMNListDiff;
class CMasternodeMetaMan;
class CMasternodeSync;
class CNode;

enum ServiceFlags : uint64_t;

/**
 * This class handles the p2p message MNAUTH. MNAUTH is sent directly after VERACK and authenticates the sender as a
 * masternode. It is only sent when the sender is actually a masternode.
 *
 * MNAUTH signs a challenge that was previously sent via VERSION. The challenge is signed differently depending on
 * the connection being an inbound or outbound connection, which avoids MITM of this form:
 *   node1 <- Eve -> node2
 * while still allowing:
 *   node1 -> Eve -> node2
 *
 * This is fine as we only use this mechanism for DoS protection. It allows us to keep masternode connections open for
 * a very long time without evicting the connections when inbound connection limits are hit (non-MNs will then be evicted).
 *
 * If we ever want to add transfer of sensitive data, THIS AUTHENTICATION MECHANISM IS NOT ENOUGH!! We'd need to implement
 * proper encryption for these connections first.
 */

class CMNAuth
{
public:
    uint256 proRegTxHash;
    CBLSSignature sig;
    //! In MNAUTHP384, in place of sig: by the masternode's P-384 operator key
    tvrf::EcdsaSig sigP384;

    SERIALIZE_METHODS(CMNAuth, obj)
    {
        READWRITE(obj.proRegTxHash, obj.sig);
    }

    //! The proof by the P-384 operator key is sent when a connection is made (or the key is
    //! registered) and once more when the tip has moved: the peer may have been a block behind
    //! the shadow stage or the key registration the first time. A last time it is sent once the
    //! chain has named the height of the exclusive stage, a switch period ahead: at that height
    //! the peer closes the connection of a masternode it has no such proof of. (The block before
    //! that height would be too late, the peer may connect the next one before the proof arrives.)
    static constexpr uint8_t MAX_P384_PROOFS_SENT{2};
    static constexpr uint8_t MAX_P384_PROOFS_SENT_NAMED{3};

    /** Where the P-384 deployment stands at the tip, as far as it matters here. */
    struct P384State {
        //! The tip is in the shadow stage or later: a proof by the P-384 operator key (MNAUTHP384)
        //! is given and taken next to the BLS one. It does not replace it yet.
        bool proofs{false};
        //! The tip is in the exclusive stage. A BLS signature then proves nothing: a BLS MNAUTH
        //! is not accepted and the P-384 proof is what makes a peer a masternode. Otherwise
        //! whoever can forge a BLS signature could pose as any masternode, and take over the
        //! connection a node keeps with the real one.
        bool bls_retired{false};
        //! A switch check has named the first height of the exclusive stage (which may have come since)
        bool exclusive_named{false};

        uint8_t ProofsToSend() const { return exclusive_named ? MAX_P384_PROOFS_SENT_NAMED : MAX_P384_PROOFS_SENT; }
    };

    /**
     * Send what has not been sent on this connection yet: the BLS answer to the peer's challenge
     * unless BLS is retired, and the P-384 answer from the shadow stage if `p384_key_registered`
     * (this masternode's own key is the one in the list at the tip). Called when the connection
     * is made and again when the tip moves, so that a connection made before the shadow stage
     * carries the P-384 proof by the time BLS is retired.
     */
    static void PushMNAUTH(CNode& peer, CConnman& connman, const CActiveMasternodeManager& mn_activeman, P384State p384,
                           bool p384_key_registered);

    /**
     * @pre CMasternodeMetaMan's database must be successfully loaded before
     *      attempting to call this function regardless of sync state
     */
    [[nodiscard]] static MessageProcessingResult ProcessMessage(CNode& peer, ServiceFlags node_services, CConnman& connman, CMasternodeMetaMan& mn_metaman,
                                                                const CActiveMasternodeManager* const mn_activeman, const CMasternodeSync& mn_sync,
                                                                const CDeterministicMNList& tip_mn_list, P384State p384, std::string_view msg_type, DataStream& vRecv);
    /**
     * Called when the tip is in the exclusive stage: a peer that is a masternode by a BLS proof
     * alone is one no longer, and its connection is closed (it connects again and proves itself
     * with its P-384 key, if it has one).
     */
    static void DropBLSOnlyMasternodes(CConnman& connman);
    /**
     * Called when the P-384 operator key registered for this masternode has changed: a proof sent
     * before was by another key or was dropped by the peer with the key it was for, so the proof
     * is owed again on every connection.
     */
    static void ForgetP384ProofsSent(CConnman& connman);
    //! Whether a block's change of the masternode list touches the P-384 operator key registered for this masternode
    static bool IsOwnP384KeyChanged(const CActiveMasternodeManager& mn_activeman, const CDeterministicMNList& old_list,
                                    const CDeterministicMNListDiff& diff);
    //! Whether this masternode's own P-384 operator key is the one registered for it in `tip_mn_list`
    [[nodiscard]] static bool IsOwnP384KeyRegistered(const CActiveMasternodeManager& mn_activeman, const CDeterministicMNList& tip_mn_list);
    static void NotifyMasternodeListChanged(bool undo, const CDeterministicMNList& oldMNList, const CDeterministicMNListDiff& diff, CConnman& connman);
};


#endif // BITCOIN_EVO_MNAUTH_H

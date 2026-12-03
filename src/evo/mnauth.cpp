// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/mnauth.h>

#include <llmq/params.h>

#include <active/masternode.h>
#include <bls/bls.h>
#include <evo/deterministicmns.h>
#include <llmq/utils.h>
#include <masternode/meta.h>
#include <masternode/sync.h>

#include <chainparams.h>
#include <common/args.h>
#include <logging.h>
#include <net.h>
#include <netmessagemaker.h>
#include <util/time.h>

namespace {
//! What a masternode signs with its P-384 operator key to answer a challenge
uint256 P384SignHash(const tvrf::OperatorPubKey& pubkey, const uint256& challenge, bool inbound, int version)
{
    return ::SerializeHash(std::make_tuple(std::string{"mnauth-p384"}, pubkey, challenge, inbound, version));
}
} // namespace

void CMNAuth::PushMNAUTH(CNode& peer, CConnman& connman, const CActiveMasternodeManager& mn_activeman, P384State p384,
                         bool p384_key_registered)
{
    CMNAuth mnauth;
    if (mn_activeman.GetProTxHash().IsNull()) {
        return;
    }

    const auto receivedMNAuthChallenge = peer.GetReceivedMNAuthChallenge();
    if (receivedMNAuthChallenge.IsNull()) {
        return;
    }
    // We include fInbound in signHash to forbid interchanging of challenges by a man in the middle (MITM). This way
    // we protect ourselves against MITM in this form:
    //   node1 <- Eve -> node2
    // It does not protect against:
    //   node1 -> Eve -> node2
    // This is ok as we only use MNAUTH as a DoS protection and not for sensitive stuff
    int nOurNodeVersion{PROTOCOL_VERSION};
    if (Params().GetChainType() != ChainType::MAIN && gArgs.IsArgSet("-pushversion")) {
        nOurNodeVersion = gArgs.GetIntArg("-pushversion", PROTOCOL_VERSION);
    }
    mnauth.proRegTxHash = mn_activeman.GetProTxHash();
    if (!p384.bls_retired && !peer.m_sent_mnauth.exchange(true)) {
        const uint256 signHash{::SerializeHash(std::make_tuple(mn_activeman.GetPubKey(), receivedMNAuthChallenge, peer.IsInboundConn(), nOurNodeVersion))};

        // all clients uses basic BLS
        mnauth.sig = mn_activeman.Sign(signHash);

        LogPrint(BCLog::NET_NETCONN, "CMNAuth::%s -- Sending MNAUTH, peer=%d\n", __func__, peer.GetId());
        connman.PushMessage(&peer, NetMsg::Make(NetMsgType::MNAUTH, mnauth));
    }
    // Without a registered P-384 operator key this masternode cannot prove what it is once BLS is retired
    if (p384.proofs && p384_key_registered && mn_activeman.HasP384OperatorKey() &&
        peer.m_sent_mnauth_p384.load() < p384.ProofsToSend()) {
        ++peer.m_sent_mnauth_p384;
        mnauth.sigP384 = mn_activeman.SignP384(P384SignHash(mn_activeman.GetP384PubKey(), receivedMNAuthChallenge,
                                                             peer.IsInboundConn(), nOurNodeVersion));
        LogPrint(BCLog::NET_NETCONN, "CMNAuth::%s -- Sending MNAUTHP384, peer=%d\n", __func__, peer.GetId());
        connman.PushMessage(&peer, NetMsg::Make(NetMsgType::MNAUTHP384, mnauth.proRegTxHash, mnauth.sigP384));
    }
}

bool CMNAuth::IsOwnP384KeyRegistered(const CActiveMasternodeManager& mn_activeman, const CDeterministicMNList& tip_mn_list)
{
    if (!mn_activeman.HasP384OperatorKey()) return false;
    const auto dmn{tip_mn_list.GetMN(mn_activeman.GetProTxHash())};
    return dmn && dmn->pdmnState->pubKeyOperatorP384 == mn_activeman.GetP384PubKey();
}

bool CMNAuth::IsOwnP384KeyChanged(const CActiveMasternodeManager& mn_activeman, const CDeterministicMNList& old_list,
                                  const CDeterministicMNListDiff& diff)
{
    const uint256 own{mn_activeman.GetProTxHash()};
    if (own.IsNull()) return false;
    const auto dmn{old_list.GetMN(own)};
    if (!dmn) return std::ranges::any_of(diff.addedMNs, [&](const auto& added) { return added->proTxHash == own; });
    const auto updated{diff.updatedMNs.find(dmn->GetInternalId())};
    return diff.removedMns.count(dmn->GetInternalId()) > 0 ||
           (updated != diff.updatedMNs.end() && (updated->second.fields & CDeterministicMNStateDiff::Field_pubKeyOperatorP384) != 0);
}

void CMNAuth::ForgetP384ProofsSent(CConnman& connman)
{
    LogPrint(BCLog::NET_NETCONN, "CMNAuth::%s -- the P-384 operator key registered for this masternode changed, its proof is owed again\n", __func__);
    connman.ForEachNode([](CNode* pnode) { pnode->m_sent_mnauth_p384 = 0; });
}

void CMNAuth::DropBLSOnlyMasternodes(CConnman& connman)
{
    connman.ForEachNode([](CNode* pnode) {
        if (pnode->GetVerifiedProRegTxHash().IsNull() || !pnode->GetVerifiedP384KeyHash().IsNull()) return;
        LogPrint(BCLog::NET_NETCONN, "CMNAuth::DropBLSOnlyMasternodes -- MN %s proved itself with its BLS key only, which is retired, peer=%d\n",
                 pnode->GetVerifiedProRegTxHash().ToString(), pnode->GetId());
        pnode->fDisconnect = true;
    });
}

MessageProcessingResult CMNAuth::ProcessMessage(CNode& peer, ServiceFlags node_services, CConnman& connman, CMasternodeMetaMan& mn_metaman,
                                                const CActiveMasternodeManager* const mn_activeman, const CMasternodeSync& mn_sync,
                                                const CDeterministicMNList& tip_mn_list, P384State p384, std::string_view msg_type, DataStream& vRecv)
{
    assert(mn_metaman.IsValid());

    // MNAUTHP384 is an unknown message where the P-384 deployment cannot activate
    const bool is_p384{msg_type == NetMsgType::MNAUTHP384 && Consensus::P384Possible()};
    if ((msg_type != NetMsgType::MNAUTH && !is_p384) || !mn_sync.IsBlockchainSynced()) {
        // we can't verify MNAUTH messages when we don't have the latest MN list
        return {};
    }
    if (!is_p384 && p384.bls_retired) {
        // A BLS signature proves nothing in the exclusive stage of the P-384 deployment. The peer
        // stays an ordinary node; one that is a block behind the start of the stage is not punished.
        LogPrint(BCLog::NET_NETCONN, "CMNAuth::%s -- BLS mnauth not accepted in the exclusive stage, peer=%d\n", __func__, peer.GetId());
        return {};
    }
    if (is_p384 && !p384.proofs) {
        // Not taken before the shadow stage. A peer that is a block ahead of this node is not punished.
        return {};
    }

    CMNAuth mnauth;
    if (is_p384) {
        vRecv >> mnauth.proRegTxHash >> mnauth.sigP384;
    } else {
        vRecv >> mnauth;
    }

    if (is_p384 && !peer.GetVerifiedProRegTxHash().IsNull()) {
        // A peer that is a masternode by its BLS proof adds the proof by its P-384 operator key,
        // which is what it will be a masternode by from the exclusive stage. Nothing is gained
        // from a proof that fails, so nothing is concluded from one: the peer may know of a key
        // registration that this node has not seen yet.
        if (peer.GetVerifiedProRegTxHash() != mnauth.proRegTxHash || !peer.GetVerifiedP384KeyHash().IsNull()) return {};
        if (peer.m_failed_mnauth_p384.load() >= MAX_P384_PROOFS_SENT_NAMED) {
            // An honest masternode sends the proof that often and no more. Not verified again.
            return MisbehavingError{10, "repeated mnauthp384"};
        }
        const auto verified_dmn{tip_mn_list.GetMN(mnauth.proRegTxHash)};
        const auto verified_key{verified_dmn ? verified_dmn->pdmnState->pubKeyOperatorP384.Get() : std::nullopt};
        if (verified_key && tvrf::VerifyEcdsa(*verified_key, P384SignHash(verified_dmn->pdmnState->pubKeyOperatorP384, peer.GetSentMNAuthChallenge(),
                                                                         !peer.IsInboundConn(), peer.nVersion.load()),
                                              mnauth.sigP384)) {
            peer.SetVerifiedP384KeyHash(::SerializeHash(verified_dmn->pdmnState->pubKeyOperatorP384));
            LogPrint(BCLog::NET_NETCONN, "CMNAuth::%s -- Valid MNAUTHP384 for %s next to its MNAUTH, peer=%d\n", __func__, mnauth.proRegTxHash.ToString(), peer.GetId());
        } else {
            ++peer.m_failed_mnauth_p384;
        }
        return {};
    }
    if (is_p384 && !p384.bls_retired) {
        // Until the exclusive stage a peer is a masternode by its BLS proof, which comes first
        return {};
    }

    // only one MNAUTH allowed
    if (!peer.GetVerifiedProRegTxHash().IsNull()) {
        return MisbehavingError{100, "duplicate mnauth"};
    }

    if ((~node_services) & (NODE_NETWORK | NODE_BLOOM)) {
        // either NODE_NETWORK or NODE_BLOOM bit is missing in node's services
        return MisbehavingError{100, "mnauth from a node with invalid services"};
    }

    if (mnauth.proRegTxHash.IsNull()) {
        return MisbehavingError{100, "empty mnauth proRegTxHash"};
    }

    if (!is_p384 && !mnauth.sig.IsValid()) {
        LogPrint(BCLog::NET_NETCONN, "CMNAuth::ProcessMessage -- invalid mnauth for protx=%s with sig=%s\n",
                 mnauth.proRegTxHash.ToString(), mnauth.sig.ToString());
        return MisbehavingError{100, "invalid mnauth signature"};
    }

    const auto dmn = tip_mn_list.GetMN(mnauth.proRegTxHash);
    if (!dmn) {
        // in case node was unlucky and not up to date, just let it be connected as a regular node, which gives it
        // a chance to get up-to-date and thus realize that it's not a MN anymore. We still give it a
        // low DoS score.
        return MisbehavingError{10, "missing mnauth masternode"};
    }

    const CBLSPublicKey pubKey(dmn->pdmnState->pubKeyOperator.Get());
    // See comment in PushMNAUTH (fInbound is negated here as we're on the other side of the connection)
    const uint256 signHash{::SerializeHash(std::make_tuple(pubKey, peer.GetSentMNAuthChallenge(), !peer.IsInboundConn(), peer.nVersion.load()))};
    LogPrint(BCLog::NET_NETCONN, "CMNAuth::%s -- constructed signHash for nVersion %d, peer=%d\n", __func__, peer.nVersion, peer.GetId());

    if (is_p384) {
        const auto p384_key{dmn->pdmnState->pubKeyOperatorP384.Get()};
        if (!p384_key || !tvrf::VerifyEcdsa(*p384_key, P384SignHash(dmn->pdmnState->pubKeyOperatorP384, peer.GetSentMNAuthChallenge(),
                                                                 !peer.IsInboundConn(), peer.nVersion.load()),
                                             mnauth.sigP384)) {
            // As below: the masternode may not know its fate yet
            return MisbehavingError{10, "mnauthp384 signature verification failed"};
        }
    } else if (!mnauth.sig.VerifyInsecure(dmn->pdmnState->pubKeyOperator.Get(), signHash)) {
        // Same as above, MN seems to not know its fate yet, so give it a chance to update. If this is a
        // malicious node (DoSing us), it'll get banned soon.
        return MisbehavingError{10, "mnauth signature verification failed"};
    }

    if (!peer.IsInboundConn()) {
        mn_metaman.SetLastOutboundSuccess(mnauth.proRegTxHash, GetTime<std::chrono::seconds>().count());
        if (peer.m_masternode_probe_connection) {
            LogPrint(BCLog::NET_NETCONN, "CMNAuth::ProcessMessage -- Masternode probe successful for %s, disconnecting. peer=%d\n",
                     mnauth.proRegTxHash.ToString(), peer.GetId());
            peer.fDisconnect = true;
            return {};
        }
    }

    const uint256 myProTxHash = mn_activeman != nullptr ? mn_activeman->GetProTxHash() : uint256();

    connman.ForEachNode([&](CNode* pnode2) {
        if (peer.fDisconnect) {
            // we've already disconnected the new peer
            return;
        }

        if (pnode2->GetVerifiedProRegTxHash() == mnauth.proRegTxHash) {
            if (mn_activeman != nullptr && !myProTxHash.IsNull()) {
                const auto deterministicOutbound = llmq::utils::DeterministicOutboundConnection(myProTxHash, mnauth.proRegTxHash);
                LogPrint(BCLog::NET_NETCONN, "CMNAuth::ProcessMessage -- Masternode %s has already verified as peer %d, deterministicOutbound=%s. peer=%d\n",
                         mnauth.proRegTxHash.ToString(), pnode2->GetId(), deterministicOutbound.ToString(), peer.GetId());
                if (deterministicOutbound == myProTxHash) {
                    // NOTE: do not drop inbound nodes here, mark them as probes so that
                    // they would be disconnected later in CMasternodeUtils::DoMaintenance
                    if (pnode2->IsInboundConn()) {
                        LogPrint(BCLog::NET_NETCONN, "CMNAuth::ProcessMessage -- marking old inbound for dropping it later, peer=%d\n", pnode2->GetId());
                        pnode2->m_masternode_probe_connection = true;
                    } else if (peer.IsInboundConn()) {
                        LogPrint(BCLog::NET_NETCONN, "CMNAuth::ProcessMessage -- marking new inbound for dropping it later, peer=%d\n", peer.GetId());
                        peer.m_masternode_probe_connection = true;
                    }
                } else {
                    if (!pnode2->IsInboundConn()) {
                        LogPrint(BCLog::NET_NETCONN, "CMNAuth::ProcessMessage -- dropping old outbound, peer=%d\n", pnode2->GetId());
                        pnode2->fDisconnect = true;
                    } else if (!peer.IsInboundConn()) {
                        LogPrint(BCLog::NET_NETCONN, "CMNAuth::ProcessMessage -- dropping new outbound, peer=%d\n", peer.GetId());
                        peer.fDisconnect = true;
                    }
                }
            } else {
                LogPrint(BCLog::NET_NETCONN, "CMNAuth::ProcessMessage -- Masternode %s has already verified as peer %d, dropping new connection. peer=%d\n",
                         mnauth.proRegTxHash.ToString(), pnode2->GetId(), peer.GetId());
                peer.fDisconnect = true;
            }
        }
    });

    if (peer.fDisconnect) {
        return {};
    }

    // The key the peer proved itself with: a change of that key ends the connection (NotifyMasternodeListChanged)
    const uint256 verified_key_hash{is_p384 ? ::SerializeHash(dmn->pdmnState->pubKeyOperatorP384)
                                            : dmn->pdmnState->OperatorKey().GetHash()};
    if (!connman.TryMarkVerified(peer.GetId(), mnauth.proRegTxHash, verified_key_hash)) {
        // At the verified-inbound cap for this identity. Not a misbehavior: a legitimate
        // reconnect racing not-yet-reaped stale legs must not be banned.
        peer.fDisconnect = true;
        return {};
    }
    if (is_p384) peer.SetVerifiedP384KeyHash(verified_key_hash);

    if (!peer.m_masternode_iqr_connection && connman.IsMasternodeQuorumRelayMember(peer.GetVerifiedProRegTxHash())) {
        // Tell our peer that we're interested in plain LLMQ recovered signatures.
        // Otherwise, the peer would only announce/send messages resulting from QRECSIG,
        // e.g. InstantSend locks or ChainLocks. SPV and regular full nodes should not send
        // this message as they are usually only interested in the higher level messages.
        connman.PushMessage(&peer, NetMsg::Make(NetMsgType::QSENDRECSIGS, true));
        peer.m_masternode_iqr_connection = true;
    }

    LogPrint(BCLog::NET_NETCONN, "CMNAuth::%s -- Valid MNAUTH for %s, peer=%d\n", __func__, mnauth.proRegTxHash.ToString(), peer.GetId());
    return {};
}

void CMNAuth::NotifyMasternodeListChanged(bool undo, const CDeterministicMNList& oldMNList, const CDeterministicMNListDiff& diff, CConnman& connman)
{
    // we're only interested in updated/removed MNs. Added MNs are of no interest for us
    if (diff.updatedMNs.empty() && diff.removedMns.empty()) {
        return;
    }

    connman.ForEachNode([&oldMNList, &diff](CNode* pnode) {
        const auto verifiedProRegTxHash = pnode->GetVerifiedProRegTxHash();
        if (verifiedProRegTxHash.IsNull()) {
            return;
        }
        const auto verifiedDmn = oldMNList.GetMN(verifiedProRegTxHash);
        if (!verifiedDmn) {
            return;
        }
        bool doRemove = false;
        if (diff.removedMns.count(verifiedDmn->GetInternalId())) {
            doRemove = true;
        } else if (const auto it = diff.updatedMNs.find(verifiedDmn->GetInternalId()); it != diff.updatedMNs.end()) {
            // A peer that proved itself with the P-384 key is not affected by a new BLS key as such;
            // when the owner changes operators the P-384 key is cleared too, which the next rule sees
            if ((it->second.fields & CDeterministicMNStateDiff::Field_pubKeyOperator) &&
                it->second.state.OperatorKey().GetHash() != pnode->GetVerifiedPubKeyHash() &&
                verifiedDmn->pdmnState->OperatorKey().GetHash() == pnode->GetVerifiedPubKeyHash()) {
                doRemove = true;
            }
            // The peer proved to hold the P-384 operator key that was just replaced. If that proof
            // is what makes it a masternode here, it is one no longer; if its BLS proof does (before
            // the exclusive stage), it stays one and has no P-384 proof any more.
            // With a new key registered the peer proves itself anew, as often as with the first
            if (it->second.fields & CDeterministicMNStateDiff::Field_pubKeyOperatorP384) pnode->m_failed_mnauth_p384 = 0;
            if ((it->second.fields & CDeterministicMNStateDiff::Field_pubKeyOperatorP384) &&
                !verifiedDmn->pdmnState->pubKeyOperatorP384.IsNull() &&
                ::SerializeHash(verifiedDmn->pdmnState->pubKeyOperatorP384) == pnode->GetVerifiedP384KeyHash()) {
                if (pnode->GetVerifiedPubKeyHash() == pnode->GetVerifiedP384KeyHash()) {
                    doRemove = true;
                } else {
                    pnode->SetVerifiedP384KeyHash(uint256{});
                }
            }
        }

        if (doRemove) {
            LogPrint(BCLog::NET_NETCONN, "CMNAuth::NotifyMasternodeListChanged -- Disconnecting MN %s due to key changed/removed, peer=%d\n",
                     verifiedProRegTxHash.ToString(), pnode->GetId());
            pnode->fDisconnect = true;
        }
    });
}

// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <compat/compat.h>
#include <masternode/meta.h>
#include <net.h>
#include <netaddress.h>
#include <net_processing.h>
#include <netmessagemaker.h>
#include <node/protocol_version.h>
#include <protocol.h>
#include <script/script.h>
#include <streams.h>
#include <sync.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util/net.h>
#include <test/util/mining.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <test/util/validation.h>
#include <uint256.h>
#include <util/check.h>
#include <util/chaintype.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>

#include <algorithm>
#include <chrono>
#include <ios>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace {
const TestingSetup* g_setup;

//! A handful of ids, so that several peers announce, are asked for and send the same object
uint256 ObjectId(uint8_t n) { return uint256{static_cast<uint8_t>(n % 8 + 1)}; }

/** Stands where the handler of attestations and certificates stands, and does with the peer
 *  manager what that one does with it for an object that arrives: the request is consumed, and
 *  the object is then either one more answer of this peer or one the node now has. Whether an
 *  object is valid is that handler's and the other targets'; here it is the second byte. */
class ObjectHandler final : public NetHandler
{
public:
    using NetHandler::NetHandler;

    //! What a step did: the objects that a peer sent, and those that the node then had
    std::vector<std::pair<NodeId, CInv>> m_sent;
    std::vector<CInv> m_accepted;

    void ProcessMessage(CNode& pfrom, const std::string& msg_type, DataStream& vRecv) override
    {
        const bool attestation{msg_type == NetMsgType::PQCLATT};
        if (!attestation && msg_type != NetMsgType::PQCLCERT) return;
        uint8_t n, accepted;
        vRecv >> n >> accepted;
        const CInv inv{attestation ? MSG_PQCL_ATT : MSG_PQCL_CERT, ObjectId(n)};
        LOCK(::cs_main);
        m_sent.emplace_back(pfrom.GetId(), inv);
        // An object that was not asked for is dropped unread, as that handler drops it
        if (m_peer_manager->PeerConsumeGetDataResponse(pfrom.GetId(), inv) == GetDataResponse::UNREQUESTED) return;
        m_peer_manager->PeerEraseObjectRequest(pfrom.GetId(), inv);
        if (accepted & 1) {
            m_peer_manager->PeerForgetObjectRequest(inv);
            m_accepted.push_back(inv);
        }
    }
};

ObjectHandler* g_handler;

//! After this long a request has run out (GetObjectInterval of these types)
constexpr std::chrono::seconds REQUEST_INTERVAL{5};

struct PeerRequests {
    std::vector<std::pair<CInv, std::chrono::microseconds>> asked_beside;
    int run_out{0};
    size_t tracked{0};
};

PeerRequests RequestsOf(const CNode& node)
{
    CNodeStateStats stats;
    Assert(g_setup->m_node.peerman->GetNodeStateStats(node.GetId(), stats));
    return {std::move(stats.m_pqcl_asked_beside), stats.m_pqcl_requests_run_out,
            g_setup->m_node.peerman->PeerGetRequestedObjectCount(node.GetId())};
}

template <typename T>
bool Has(const std::vector<T>& in, const T& what) { return std::find(in.begin(), in.end(), what) != in.end(); }
} // namespace

void initialize_pqattest_object_requests()
{
    static const auto testing_setup = MakeNoLogFileContext<const TestingSetup>(ChainType::REGTEST);
    g_setup = testing_setup.get();
    for (int i = 0; i < 2 * COINBASE_MATURITY; i++) {
        MineBlock(g_setup->m_node, CScript() << OP_TRUE);
    }
    SyncWithValidationInterfaceQueue();
    // Nothing that a peer announces is asked for during the initial download
    auto& chainman{static_cast<TestChainstateManager&>(*g_setup->m_node.chainman)};
    if (chainman.IsInitialBlockDownload()) chainman.JumpOutOfIbd();
    // Every message of Dash's own passes the handler of mnauth, which asserts that this store
    // was loaded or written. No test setup does either.
    Assert(g_setup->m_node.mn_metaman->LoadCache(/*load_cache=*/false));
    auto handler{std::make_unique<ObjectHandler>(g_setup->m_node.peerman.get())};
    g_handler = handler.get();
    g_setup->m_node.peerman->AddExtraHandler(std::move(handler));
}

// Announcements, requests and answers of attestations and certificates between several peers,
// with the clock moving: the request that is made beside one that is out, what is counted when
// it runs out, and what is forgotten when the object comes from the peer or from another.
FUZZ_TARGET(pqattest_object_requests, .init = initialize_pqattest_object_requests)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());

    ConnmanTestMsg& connman = *static_cast<ConnmanTestMsg*>(g_setup->m_node.connman.get());
    int64_t now{1610000000};
    SetMockTime(now);

    LOCK(NetEventsInterface::g_msgproc_mutex);

    // Two peers of the node's own choosing and two that chose it, all through the handshake:
    // what is fuzzed is what they announce and send, and when
    FuzzedDataProvider no_data{nullptr, 0};
    std::vector<CNode*> peers;
    for (int i = 0; i < 4; ++i) {
        // Addresses that are not routable: what is counted for such a peer is kept for its
        // connection and gone with it, so that one input leaves nothing for the next
        in_addr ip;
        ip.s_addr = htonl(0x0a000001 + (i << 16));
        peers.push_back(new CNode{i,
                                  std::make_shared<FuzzedSock>(no_data),
                                  CAddress{CService{ip, 8333}, NODE_NETWORK},
                                  /*nKeyedNetGroupIn=*/static_cast<uint64_t>(i),
                                  /*nLocalHostNonceIn=*/static_cast<uint64_t>(i),
                                  CAddress{},
                                  /*addrNameIn=*/"",
                                  i < 2 ? ConnectionType::OUTBOUND_FULL_RELAY : ConnectionType::INBOUND,
                                  /*inbound_onion=*/false});
        CNode& p2p_node = *peers.back();
        connman.Handshake(p2p_node, /*successfully_connected=*/true, /*remote_services=*/NODE_NETWORK,
                          /*local_services=*/NODE_NETWORK, /*version=*/PROTOCOL_VERSION, /*relay_txs=*/true);
        connman.AddTestNode(p2p_node);
    }

    // Two bytes a step, so that every byte of an input decides something: who, what, which of the
    // eight objects; how many seconds have passed (a request runs out after five), attestation or
    // certificate, and whether the node accepts the object that is sent. At most seven seconds a
    // step and 400 steps: within the hour for which a peer's occasions are counted, so that what
    // is checked below of the count holds (it never falls)
    LIMITED_WHILE(fuzzed_data_provider.remaining_bytes() >= 2, 400)
    {
        const auto what{fuzzed_data_provider.ConsumeIntegral<uint8_t>()};
        const auto how{fuzzed_data_provider.ConsumeIntegral<uint8_t>()};
        now += how & 7;
        SetMockTime(now);

        CNode& node{*peers[what & 3]};
        const uint8_t object{static_cast<uint8_t>(what >> 5)};
        const bool certificate{(how & 8) != 0};
        const CInv inv{certificate ? MSG_PQCL_CERT : MSG_PQCL_ATT, ObjectId(object)};
        CSerializedNetMsg net_msg;
        switch ((what >> 2) & 7) {
        case 0:
        case 1:
            net_msg = NetMsg::Make(NetMsgType::INV, std::vector<CInv>{inv});
            break;
        case 2:
            net_msg = NetMsg::Make(NetMsgType::INV, std::vector<CInv>{inv, CInv{inv.type, ObjectId(static_cast<uint8_t>(object + 1))}});
            break;
        case 3:
            net_msg = NetMsg::Make(NetMsgType::NOTFOUND, std::vector<CInv>{inv});
            break;
        case 4:
        case 5:
            net_msg = NetMsg::Make(certificate ? NetMsgType::PQCLCERT : NetMsgType::PQCLATT, object,
                                   static_cast<uint8_t>(how >> 4));
            break;
        case 6:
            net_msg.m_type = fuzzed_data_provider.ConsumeBytesAsString(CMessageHeader::COMMAND_SIZE).c_str();
            net_msg.data = ConsumeRandomLengthByteVector(fuzzed_data_provider, 1024);
            break;
        default:
            // Nothing arrives: the node only looks at what it has out with this peer
            break;
        }

        std::vector<PeerRequests> before;
        for (const CNode* peer : peers) before.push_back(RequestsOf(*peer));
        g_handler->m_sent.clear();
        g_handler->m_accepted.clear();
        connman.FlushSendBuffer(node);
        if (!net_msg.m_type.empty()) (void)connman.ReceiveMsgFrom(node, std::move(net_msg));

        bool more_work{true};
        while (more_work) {
            node.fPauseSend = false;
            try {
                more_work = connman.ProcessMessagesOnce(node);
            } catch (const std::ios_base::failure&) {
            }
            g_setup->m_node.peerman->SendMessages(&node);
        }

        // What is counted against a peer, against what the step did. A request that is made
        // beside is out until the peer sends the object, the node has it from anybody, or the
        // node looks at what it has out with that peer after the interval: only the last is
        // counted, once however many run out together.
        const std::chrono::microseconds time{std::chrono::seconds{now}};
        for (size_t i = 0; i < peers.size(); ++i) {
            const CNode& peer{*peers[i]};
            const PeerRequests after{RequestsOf(peer)};
            const bool acted{&peer == &node};
            bool ran_out{false};
            for (const auto& asked : before[i].asked_beside) {
                const bool sent{Has(g_handler->m_sent, {peer.GetId(), asked.first})};
                const bool accepted{Has(g_handler->m_accepted, asked.first)};
                const bool still_out{Has(after.asked_beside, asked)};
                if (sent || accepted) {
                    Assert(!still_out);
                } else if (acted && asked.second + REQUEST_INTERVAL <= time) {
                    // A peer that is being disconnected is not looked at anymore
                    Assert(!still_out || node.fDisconnect);
                    ran_out = !still_out;
                } else {
                    Assert(still_out);
                }
            }
            for (const auto& asked : after.asked_beside) {
                Assert(!Has(g_handler->m_accepted, asked.first));
                Assert(asked.second == time || Has(before[i].asked_beside, asked));
            }
            Assert(after.run_out >= before[i].run_out && after.run_out <= before[i].run_out + 1);
            if (ran_out) Assert(after.run_out > 0);
            // The requests that the tracker has out run out for a peer whoever the node looks at
            if (after.run_out > before[i].run_out) Assert(ran_out || before[i].tracked > 0);
        }
    }
    SyncWithValidationInterfaceQueue();
    g_setup->m_node.connman->StopNodes();
}

#!/usr/bin/env python3
"""es_protect plugin tests: EVPN multihoming data plane"""

import ipaddress
import os
import unittest

from framework import VppTestCase
from asfframework import VppTestRunner
from config import config
from vpp_bond_interface import VppBondInterface
from vpp_bvi_interface import VppBviInterface
from vpp_l2 import L2_PORT_TYPE
from vpp_neighbor import VppNeighbor
from vpp_papi import VppEnum
from vpp_sub_interface import L2_VTR_OP, VppDot1QSubint
from vpp_vxlan_tunnel import VppVxlanTunnel

from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Dot1Q, Ether
from scapy.layers.vxlan import VXLAN
from scapy.packet import Raw

NO_GROUP = 0xFFFFFFFF
VXLAN_PORT = 4789

BD = 10  # untagged member pg1
BD_TAGGED = 20  # tagged member pg1.20
L2_VNI = 1000
L2_VNI_TAGGED = 2000
L3_VNI = 5000

HOST_MAC = "00:00:00:aa:00:01"  # behind the ES port, bridge domain BD
HOST_MAC_TAGGED = "00:00:00:aa:00:02"  # behind the ES port, BD_TAGGED
BOND_HOST_MAC = "00:00:00:aa:00:03"  # behind the ES bond, BD
REMOTE_MAC = "00:00:00:bb:00:01"  # behind a remote VTEP group
UNKNOWN_MAC = "00:00:00:ee:00:01"  # in no L2 FIB: unknown unicast
LEARNED_MAC = "00:00:00:ee:00:02"  # learned behind the ES port
LOCAL_RMAC = "02:00:00:00:00:aa"
PEER_RMACS = ["02:00:00:00:01:01", "02:00:00:00:01:02"]
# a source-independent (decap-any) tunnel to L2, SONiC's VPP patch 0017
VXLAN_DECAP_ANY_L2 = 1 << 31 | 1


@unittest.skipIf("vxlan" in config.excluded_plugins, "Exclude VXLAN plugin tests")
class TestEsProtect(VppTestCase):
    """es_protect plugin"""

    extra_vpp_plugin_config = [
        "plugin",
        "es_protect_plugin.so",
        "{",
        "enable",
        "}",
    ]

    @classmethod
    def setUpClass(cls):
        super(TestEsProtect, cls).setUpClass()
        cls.enum = VppEnum.vl_api_es_protect_state_t
        cls.mode = VppEnum.vl_api_es_protect_mode_t
        cls.admin = VppEnum.vl_api_es_protect_admin_t
        cls.reason = VppEnum.vl_api_es_protect_reason_t

        # pg0: underlay to the remote VTEPs
        # pg1: the ES port, untagged in BD and tagged (pg1.20) in BD_TAGGED
        # pg2: a local port in BD, pg3 one in BD_TAGGED
        # pg4: a routed port
        # pg5: the member of an ES bond
        cls.create_pg_interfaces(range(6))
        cls.create_bvi_interfaces(1)
        for i in cls.pg_interfaces + cls.bvi_interfaces:
            i.admin_up()

        cls.pg0.config_ip4()
        cls.pg0.config_ip6()
        cls.pg0.generate_remote_hosts(3)
        cls.pg0.configure_ipv4_neighbors()
        cls.pg0.configure_ipv6_neighbors()
        cls.vtep = cls.pg0.local_ip4
        cls.peers = [h.ip4 for h in cls.pg0.remote_hosts[1:3]]
        cls.peer_macs = [h.mac for h in cls.pg0.remote_hosts[1:3]]
        cls.pg4.config_ip4()
        cls.pg4.resolve_arp()

        for bd in (BD, BD_TAGGED):
            cls.vapi.bridge_domain_add_del_v2(
                bd_id=bd, is_add=1, flood=1, uu_flood=1, forward=1, learn=0
            )
        cls.sub20 = VppDot1QSubint(cls, cls.pg1, BD_TAGGED)
        cls.sub20.admin_up()
        cls.sub20.set_vtr(L2_VTR_OP.L2_POP_1)
        for itf, bd in (
            (cls.pg1, BD),
            (cls.pg2, BD),
            (cls.sub20, BD_TAGGED),
            (cls.pg3, BD_TAGGED),
        ):
            cls.vapi.sw_interface_set_l2_bridge(
                rx_sw_if_index=itf.sw_if_index, bd_id=bd
            )
        cls.vapi.sw_interface_set_l2_bridge(
            rx_sw_if_index=cls.bvi0.sw_if_index, bd_id=BD, port_type=L2_PORT_TYPE.BVI
        )
        cls.bvi0.config_ip4()
        cls.host_ip = cls.bvi0.remote_ip4
        VppNeighbor(cls, cls.bvi0.sw_if_index, HOST_MAC, cls.host_ip).add_vpp_config()

        # the remote VTEPs' tunnels, as the EVPN control plane makes them
        cls.tunnels = {}
        for peer in cls.peers:
            for bd, vni in ((BD, L2_VNI), (BD_TAGGED, L2_VNI_TAGGED)):
                t = VppVxlanTunnel(cls, src=cls.vtep, dst=peer, vni=vni)
                t.add_vpp_config()
                t.admin_up()
                cls.vapi.sw_interface_set_l2_bridge(
                    rx_sw_if_index=t.sw_if_index, bd_id=bd, shg=1
                )
                cls.tunnels[(peer, bd)] = t

        cls.vapi.l2fib_add_del(
            mac=HOST_MAC, bd_id=BD, sw_if_index=cls.pg1.sw_if_index, static_mac=1
        )
        cls.vapi.l2fib_add_del(
            mac=HOST_MAC_TAGGED,
            bd_id=BD_TAGGED,
            sw_if_index=cls.sub20.sw_if_index,
            static_mac=1,
        )

        cls.vapi.es_protect_nhg_set(
            nhg_id=1, n_peers=2, peers=cls.make_peers(cls.vtep, cls.peers)
        )
        cls.vapi.es_protect_bd_set(
            is_add=True, bd_id=BD, l2_vni=L2_VNI, l3_vni=L3_VNI, local_rmac=LOCAL_RMAC
        )
        cls.vapi.es_protect_bd_set(
            is_add=True,
            bd_id=BD_TAGGED,
            l2_vni=L2_VNI_TAGGED,
            l3_vni=0,
            local_rmac=LOCAL_RMAC,
        )
        for itf in (cls.pg1, cls.sub20):
            cls.vapi.es_protect_intf_enable_disable(
                sw_if_index=itf.sw_if_index, enable=True
            )
        # the class's configuration outlives each test's teardown
        cls.registry.unregister_all(cls.logger)

    @classmethod
    def tearDownClass(cls):
        super(TestEsProtect, cls).tearDownClass()

    @classmethod
    def make_peers(cls, src, dsts):
        return [
            {"src": src, "dst": dst, "udp_port": VXLAN_PORT, "rmac": rmac}
            for dst, rmac in zip(dsts, PEER_RMACS)
        ]

    def setUp(self):
        super(TestEsProtect, self).setUp()
        self.pg1.admin_up()
        self.sub20.admin_up()
        self.protect(NO_GROUP, admin=self.admin.ES_PROTECT_ADMIN_AUTO)
        self.vapi.es_protect_port_drop_set(sw_if_index=self.pg1.sw_if_index)
        for itf in (self.pg1, self.sub20):
            self.vapi.es_protect_port_drop_set(
                sw_if_index=itf.sw_if_index, is_vlan_member=True
            )
        self.vapi.es_protect_port_isolation_set(
            sw_if_index=self.pg1.sw_if_index, n_peers=0, peers=[]
        )

    def show_commands_at_teardown(self):
        self.logger.info(self.vapi.cli("show es-protect"))
        self.logger.info(self.vapi.cli("show bridge-domain %d detail" % BD))
        self.logger.info(self.vapi.cli("show errors"))

    def protect(
        self,
        nhg_id=1,
        mode=None,
        admin=None,
        revertive=True,
        wtr_ms=0,
        itf=None,
    ):
        """Set the protection of a port and return its committed state"""
        if mode is None:
            mode = self.mode.ES_PROTECT_MODE_SOFTWARE
        if admin is None:
            admin = self.admin.ES_PROTECT_ADMIN_AUTO
        itf = itf or self.pg1
        reply = self.vapi.es_protect_port_protection_set(
            sw_if_index=itf.sw_if_index,
            nhg_id=nhg_id,
            mode=mode,
            admin=admin,
            revertive=revertive,
            wtr_ms=wtr_ms,
        )
        return reply.state

    def state(self, itf=None):
        reply = self.vapi.es_protect_port_state_get(
            sw_if_index=(itf or self.pg1).sw_if_index
        )
        return reply.state, reply.primary_up

    def flows(self, src_if, dst_mac, n=32, vlan=None):
        """Unicast frames of n flows from a local port"""
        pkts = []
        for i in range(n):
            p = Ether(src="00:00:00:cc:%02x:%02x" % (i >> 8, i & 0xFF), dst=dst_mac)
            if vlan is not None:
                p = p / Dot1Q(vlan=vlan)
            p = (
                p
                / IP(src="10.10.%d.%d" % (i >> 8, i & 0xFF), dst="10.20.0.1")
                / UDP(sport=1024 + i, dport=2048)
                / Raw(b"\xa5" * 64)
            )
            pkts.append(p)
        return pkts

    def from_peer(self, peer, vni, inner):
        """A frame of a remote VTEP on pg0, tunnel-terminated here"""
        host = next(h for h in self.pg0.remote_hosts if h.ip4 == peer)
        return (
            Ether(src=host.mac, dst=self.pg0.local_mac)
            / IP(src=peer, dst=self.vtep)
            / UDP(sport=12345, dport=VXLAN_PORT, chksum=0)
            / VXLAN(vni=vni, flags=0x8)
            / inner
        )

    def bcast(self, src_mac="00:00:00:dd:00:01"):
        return (
            Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff")
            / IP(src="10.30.0.1", dst="10.30.0.255")
            / UDP(sport=1, dport=2)
            / Raw(b"\x5a" * 64)
        )

    def check_encap(self, rx, vni, sent=None, peers=None, ip6=False):
        """Check frames sent to the ES peers, return the peers used"""
        peers = peers or self.peers
        used = set()
        for i, p in enumerate(rx):
            outer = p[IPv6] if ip6 else p[IP]
            self.assertIn(outer.dst, peers)
            self.assertEqual(outer.src, self.pg0.local_ip6 if ip6 else self.vtep)
            # as VPP's VXLAN encap: 255 (IPv6) or 254, less the rewrite's hop
            if ip6:
                self.assertEqual(outer.hlim, 254)
            else:
                self.assertEqual(outer.ttl, 253)
            self.assertEqual(p[UDP].dport, VXLAN_PORT)
            self.assert_udp_checksum_valid(p, ignore_zero_checksum=not ip6)
            self.assertEqual(p[VXLAN].vni, vni)
            self.assertEqual(p[VXLAN].flags, 0x8)
            inner = p[VXLAN].payload
            self.assertFalse(inner.haslayer(Dot1Q))
            if sent is not None:
                exp = sent[i].copy()
                if exp.haslayer(Dot1Q):
                    exp = Ether(src=exp.src, dst=exp.dst) / exp[Dot1Q].payload
                self.assertEqual(bytes(inner), bytes(exp))
            used.add(outer.dst)
        return used

    def errors(self, name):
        return self.statistics.get_err_counter(name)

    def test_primary_path(self):
        """Primary path: frames go out the port"""
        self.assertEqual(
            self.protect(admin=self.admin.ES_PROTECT_ADMIN_AUTO),
            self.enum.ES_PROTECT_STATE_PRIMARY,
        )
        pkts = self.flows(self.pg2, HOST_MAC)
        self.send_and_expect(self.pg2, pkts, self.pg1)

    def test_software_protection(self):
        """Software mode: admin PROTECTION sends known unicast to the peers"""
        self.assertEqual(
            self.protect(admin=self.admin.ES_PROTECT_ADMIN_PROTECTION),
            self.enum.ES_PROTECT_STATE_PROTECTION,
        )
        pkts = self.flows(self.pg2, HOST_MAC)
        rx = self.send_and_expect(self.pg2, pkts, self.pg0)
        self.assertEqual(self.check_encap(rx, L2_VNI, sent=pkts), set(self.peers))
        for p in rx:
            self.assertEqual(p[Ether].src, self.pg0.local_mac)
            self.assertEqual(
                p[Ether].dst, self.peer_macs[self.peers.index(p[IP].dst)]
            )
        self.pg1.assert_nothing_captured(remark="protected port")

        # the same flow always goes to the same peer
        rx = self.send_and_expect(self.pg2, pkts[:1] * 8, self.pg0)
        self.assertEqual(len({p[IP].dst for p in rx}), 1)

        # BUM is dropped: the peers get it through the flood list, whose
        # VXLAN tunnels encapsulate as the protection path does
        rx = self.send_and_expect(self.pg2, [self.bcast()], self.pg0, n_rx=2)
        self.assertEqual({p[VXLAN].vni for p in rx}, {L2_VNI})
        self.check_encap(rx, L2_VNI)
        self.pg1.assert_nothing_captured(remark="protected port, BUM")

        # back to the port
        self.assertEqual(
            self.protect(admin=self.admin.ES_PROTECT_ADMIN_PRIMARY),
            self.enum.ES_PROTECT_STATE_PRIMARY,
        )
        self.send_and_expect(self.pg2, pkts, self.pg1)
        self.assertEqual(
            self.protect(admin=self.admin.ES_PROTECT_ADMIN_AUTO),
            self.enum.ES_PROTECT_STATE_PRIMARY,
        )
        self.send_and_expect(self.pg2, pkts, self.pg1)

    def test_software_protection_tagged(self):
        """Software mode: a tagged VLAN member goes untagged in its L2 VNI"""
        self.protect(admin=self.admin.ES_PROTECT_ADMIN_PROTECTION)
        pkts = self.flows(self.pg3, HOST_MAC_TAGGED)
        rx = self.send_and_expect(self.pg3, pkts, self.pg0)
        self.check_encap(rx, L2_VNI_TAGGED, sent=pkts)
        self.pg1.assert_nothing_captured(remark="protected port")

        self.protect(admin=self.admin.ES_PROTECT_ADMIN_PRIMARY)
        rx = self.send_and_expect(self.pg3, pkts, self.pg1)
        for p in rx:
            self.assertEqual(p[Dot1Q].vlan, BD_TAGGED)

    def test_software_protection_routed(self):
        """Software mode: routed frames go in the L3 VNI to the peer's router MAC"""
        self.protect(admin=self.admin.ES_PROTECT_ADMIN_PROTECTION)
        pkts = [
            Ether(src=self.pg4.remote_mac, dst=self.pg4.local_mac)
            / IP(src=self.pg4.remote_ip4, dst=self.host_ip, ttl=64)
            / UDP(sport=1000 + i, dport=2000)
            / Raw(b"\x11" * 64)
            for i in range(16)
        ]
        rx = self.send_and_expect(self.pg4, pkts, self.pg0)
        self.check_encap(rx, L3_VNI)
        for p in rx:
            inner = p[VXLAN].payload
            self.assertEqual(inner[Ether].dst, PEER_RMACS[self.peers.index(p[IP].dst)])
            self.assertEqual(inner[Ether].src, LOCAL_RMAC)
            self.assertEqual(inner[IP].dst, self.host_ip)
            self.assertEqual(inner[IP].ttl, 63)

        # with no L3 VNI, routed frames are bridged in the L2 VNI
        self.vapi.es_protect_bd_set(
            is_add=True, bd_id=BD, l2_vni=L2_VNI, l3_vni=0, local_rmac=LOCAL_RMAC
        )
        try:
            rx = self.send_and_expect(self.pg4, pkts, self.pg0)
            self.check_encap(rx, L2_VNI)
            for p in rx:
                self.assertEqual(p[VXLAN].payload[Ether].dst, HOST_MAC)
                self.assertEqual(p[VXLAN].payload[Ether].src, self.bvi0.local_mac)
        finally:
            self.vapi.es_protect_bd_set(
                is_add=True,
                bd_id=BD,
                l2_vni=L2_VNI,
                l3_vni=L3_VNI,
                local_rmac=LOCAL_RMAC,
            )

        # nor to a peer whose router MAC is not known
        self.vapi.es_protect_nhg_set(
            nhg_id=3,
            n_peers=1,
            peers=[
                {
                    "src": self.vtep,
                    "dst": self.peers[0],
                    "udp_port": VXLAN_PORT,
                    "rmac": "00:00:00:00:00:00",
                }
            ],
        )
        try:
            self.protect(nhg_id=3, admin=self.admin.ES_PROTECT_ADMIN_PROTECTION)
            rx = self.send_and_expect(self.pg4, pkts, self.pg0)
            self.check_encap(rx, L2_VNI, peers=self.peers[:1])
            for p in rx:
                self.assertEqual(p[VXLAN].payload[Ether].dst, HOST_MAC)
        finally:
            self.protect(NO_GROUP)
            self.vapi.es_protect_nhg_del(nhg_id=3)

    def test_protection_unknown_unicast(self):
        """Protection path: unknown unicast reaches each peer once"""
        self.protect(admin=self.admin.ES_PROTECT_ADMIN_PROTECTION)
        bum_drops = "/err/es-protect-l2-out-ip4/BUM on the protection path"
        drops = self.errors(bum_drops)

        # from a local port, the flood list carries it to the peers
        uu = self.flows(self.pg2, UNKNOWN_MAC, 1)
        rx = self.send_and_expect(self.pg2, uu, self.pg0, n_rx=2)
        self.assertEqual({p[IP].dst for p in rx}, set(self.peers))
        self.check_encap(rx, L2_VNI)
        self.pg1.assert_nothing_captured(remark="protected port")

        # so it does a routed frame's, with no second copy in the L3 VNI
        ip = str(ipaddress.ip_address(self.host_ip) + 1)
        VppNeighbor(self, self.bvi0.sw_if_index, UNKNOWN_MAC, ip).add_vpp_config()
        routed = (
            Ether(src=self.pg4.remote_mac, dst=self.pg4.local_mac)
            / IP(src=self.pg4.remote_ip4, dst=ip)
            / UDP(sport=1000, dport=2000)
            / Raw(b"\x11" * 64)
        )
        rx = self.send_and_expect(self.pg4, [routed], self.pg0, n_rx=2)
        self.check_encap(rx, L2_VNI)
        self.assertEqual(self.errors(bum_drops), drops + 2)

        # from a remote VTEP outside the ES, the flood keeps it off the other
        # tunnels: the protection path's copy is the only one
        other = self.pg0.remote_ip4
        tunnel = VppVxlanTunnel(self, src=self.vtep, dst=other, vni=L2_VNI)
        tunnel.add_vpp_config()
        tunnel.admin_up()
        self.vapi.sw_interface_set_l2_bridge(
            rx_sw_if_index=tunnel.sw_if_index, bd_id=BD, shg=1
        )
        rx = self.send_and_expect(
            self.pg0, [self.from_peer(other, L2_VNI, uu[0])], self.pg0
        )
        self.check_encap(rx, L2_VNI, sent=uu)
        known = self.flows(self.pg2, HOST_MAC, 1)
        rx = self.send_and_expect(
            self.pg0, [self.from_peer(other, L2_VNI, known[0])], self.pg0
        )
        self.check_encap(rx, L2_VNI, sent=known)

        # unless the port is isolated from it: it shares the ES then, and
        # what it sends stays on the port
        self.vapi.es_protect_port_isolation_set(
            sw_if_index=self.pg1.sw_if_index, n_peers=1, peers=[other]
        )
        self.send_and_expect(
            self.pg0, [self.from_peer(other, L2_VNI, known[0])], self.pg1
        )

    def test_protection_from_peer(self):
        """Protection path: a frame from an ES peer stays on the port"""
        self.protect(admin=self.admin.ES_PROTECT_ADMIN_PROTECTION)
        kept = "/err/es-protect-l2-out-ip4/from an ES peer, not redirected"
        n = self.errors(kept)
        known = self.flows(self.pg2, HOST_MAC, 4)
        for peer in self.peers:
            rx = self.send_and_expect(
                self.pg0, [self.from_peer(peer, L2_VNI, p) for p in known], self.pg1
            )
            self.assertEqual([bytes(p) for p in rx], [bytes(p) for p in known])
        self.assertEqual(self.errors(kept), n + 2 * len(known))

        # a port that is down drops it rather than send it back
        self.pg1.admin_down()
        for peer in self.peers:
            self.send_and_assert_no_replies(
                self.pg0,
                [self.from_peer(peer, L2_VNI, p) for p in known],
                remark="from an ES peer, port down",
            )
        self.assertEqual(self.errors(kept), n + 4 * len(known))

    def l3_vni_decap(self, vtep, bd_id, ip6=False, decap_any=False):
        """An L3 VNI tunnel from vtep as the SAI driver makes it: alone in a
        bridge domain whose BVI routes what it decapsulates"""
        src = self.pg0.local_ip6 if ip6 else self.vtep
        tunnel = VppVxlanTunnel(
            self,
            src=src,
            dst=vtep,
            vni=L3_VNI,
            decap_next_index=VXLAN_DECAP_ANY_L2 if decap_any else 0xFFFFFFFF,
        )
        tunnel.add_vpp_config()
        tunnel.admin_up()
        bvi = VppBviInterface(self)
        bvi.admin_up()
        if ip6:
            self.vapi.sw_interface_ip6_enable_disable(
                sw_if_index=bvi.sw_if_index, enable=1
            )
        else:
            bvi.config_ip4()
        self.vapi.bridge_domain_add_del_v2(
            bd_id=bd_id, is_add=1, flood=1, uu_flood=1, forward=1, learn=0
        )
        self.vapi.sw_interface_set_l2_bridge(
            rx_sw_if_index=bvi.sw_if_index, bd_id=bd_id, port_type=L2_PORT_TYPE.BVI
        )
        self.vapi.sw_interface_set_l2_bridge(
            rx_sw_if_index=tunnel.sw_if_index, bd_id=bd_id
        )
        return tunnel, bvi, bd_id

    def l3_vni_decap_del(self, decap):
        tunnel, bvi, bd_id = decap
        for itf in (tunnel, bvi):
            self.vapi.sw_interface_set_l2_bridge(
                rx_sw_if_index=itf.sw_if_index, bd_id=bd_id, enable=0
            )
        self.vapi.bridge_domain_add_del_v2(bd_id=bd_id, is_add=0)
        bvi.unconfig_ip4()
        bvi.remove_vpp_config()
        tunnel.remove_vpp_config()

    def routed_from(self, vtep, decap, l3, n=8):
        """Frames vtep routes in the L3 VNI to the BVI of decap"""
        inner = [
            Ether(src="02:00:00:00:02:01", dst=decap[1].local_mac)
            / l3
            / UDP(sport=3000 + i, dport=4000)
            / Raw(b"\x22" * 64)
            for i in range(n)
        ]
        if ":" not in vtep:
            return [self.from_peer(vtep, L3_VNI, p) for p in inner]
        host = next(h for h in self.pg0.remote_hosts if h.ip6 == vtep)
        return [
            Ether(src=host.mac, dst=self.pg0.local_mac)
            / IPv6(src=vtep, dst=self.pg0.local_ip6)
            / UDP(sport=12345, dport=VXLAN_PORT)
            / VXLAN(vni=L3_VNI, flags=0x8)
            / p
            for p in inner
        ]

    def test_protection_routed_decap_any(self):
        """Protection path: a routed frame is from its outer source"""
        # the ES peer's tunnel decapsulates for VTEPs with no tunnel too
        decap = self.l3_vni_decap(self.peers[0], 30, decap_any=True)
        l3 = IP(src="10.40.0.1", dst=self.host_ip, ttl=64)
        try:
            self.protect(admin=self.admin.ES_PROTECT_ADMIN_PROTECTION)
            self.send_and_expect(
                self.pg0, self.routed_from(self.peers[0], decap, l3), self.pg1
            )
            # one from a VTEP outside the ES goes to the peers
            rx = self.send_and_expect(
                self.pg0, self.routed_from(self.pg0.remote_ip4, decap, l3), self.pg0
            )
            self.check_encap(rx, L3_VNI)
        finally:
            self.protect(NO_GROUP)
            self.l3_vni_decap_del(decap)

    def test_protection_routed_from_peer(self):
        """Protection path: a frame an ES peer routes here stays on the port"""
        other = self.pg0.remote_ip4
        decaps = {
            vtep: self.l3_vni_decap(vtep, 30 + i)
            for i, vtep in enumerate(self.peers + [other])
        }
        kept = "/err/es-protect-l2-out-ip4/from an ES peer, not redirected"
        marked = "/err/es-protect-ip4-peer/routed from an ES peer"
        l3 = IP(src="10.40.0.1", dst=self.host_ip, ttl=64)
        try:
            # on the primary path nothing is marked
            self.protect(admin=self.admin.ES_PROTECT_ADMIN_AUTO)
            n_marked = self.errors(marked)
            pkts = self.routed_from(self.peers[0], decaps[self.peers[0]], l3)
            self.send_and_expect(self.pg0, pkts, self.pg1)
            self.assertEqual(self.errors(marked), n_marked)

            self.protect(admin=self.admin.ES_PROTECT_ADMIN_PROTECTION)
            n_kept = self.errors(kept)
            for peer in self.peers:
                pkts = self.routed_from(peer, decaps[peer], l3)
                rx = self.send_and_expect(self.pg0, pkts, self.pg1)
                for p in rx:
                    self.assertEqual(p[Ether].dst, HOST_MAC)
                    self.assertEqual(p[Ether].src, self.bvi0.local_mac)
                    self.assertEqual(p[IP].dst, self.host_ip)
                    self.assertEqual(p[IP].ttl, 63)
            self.assertEqual(self.errors(kept), n_kept + 2 * len(pkts))
            self.assertEqual(self.errors(marked), n_marked + 2 * len(pkts))

            # a port that is down drops it rather than send it back
            self.pg1.admin_down()
            self.send_and_assert_no_replies(
                self.pg0,
                self.routed_from(self.peers[0], decaps[self.peers[0]], l3),
                remark="routed from an ES peer, port down",
            )
            self.pg1.admin_up()

            # from a VTEP outside the ES it goes to the peers, even if the
            # VTEP shares another ES and so has a mark
            self.vapi.es_protect_nhg_set(
                nhg_id=3, n_peers=1, peers=self.make_peers(self.vtep, [other])
            )
            n_marked = self.errors(marked)
            pkts = self.routed_from(other, decaps[other], l3)
            for shares_an_es in (True, False):
                rx = self.send_and_expect(self.pg0, pkts, self.pg0)
                self.check_encap(rx, L3_VNI)
                for p in rx:
                    inner = p[VXLAN].payload
                    self.assertEqual(
                        inner[Ether].dst, PEER_RMACS[self.peers.index(p[IP].dst)]
                    )
                    self.assertEqual(inner[IP].ttl, 63)
                if shares_an_es:
                    self.assertEqual(self.errors(marked), n_marked + len(pkts))
                    self.vapi.es_protect_nhg_del(nhg_id=3)
            self.assertEqual(self.errors(marked), n_marked + len(pkts))

            # one the port is isolated from is an ES peer
            self.vapi.es_protect_port_isolation_set(
                sw_if_index=self.pg1.sw_if_index, n_peers=1, peers=[other]
            )
            self.send_and_expect(self.pg0, pkts, self.pg1)
        finally:
            self.protect(NO_GROUP)
            for decap in decaps.values():
                self.l3_vni_decap_del(decap)

    def test_protection_routed_from_peer_ip6(self):
        """Protection path: an IPv6 frame an IPv6 ES peer routes here stays"""
        peers6 = [h.ip6 for h in self.pg0.remote_hosts[1:3]]
        self.vapi.es_protect_nhg_set(
            nhg_id=6, n_peers=2, peers=self.make_peers(self.pg0.local_ip6, peers6)
        )
        self.bvi0.config_ip6()
        self.vapi.sw_interface_ip6nd_ra_config(
            sw_if_index=self.bvi0.sw_if_index, suppress=1
        )
        neighbor = VppNeighbor(
            self, self.bvi0.sw_if_index, HOST_MAC, self.bvi0.remote_ip6
        )
        neighbor.add_vpp_config()
        decap = self.l3_vni_decap(peers6[0], 30, ip6=True)
        # past the MLD reports of the BVIs, which are IPv6 now
        self.sleep(1.5)
        marked = "/err/es-protect-ip6-peer/routed from an ES peer"
        try:
            self.protect(nhg_id=6, admin=self.admin.ES_PROTECT_ADMIN_PROTECTION)
            n_marked = self.errors(marked)
            l3 = IPv6(src="2001:db8::1", dst=self.bvi0.remote_ip6, hlim=64)
            rx = self.send_and_expect(
                self.pg0, self.routed_from(peers6[0], decap, l3), self.pg1
            )
            for p in rx:
                self.assertEqual(p[Ether].dst, HOST_MAC)
                self.assertEqual(p[IPv6].hlim, 63)
            self.assertEqual(self.errors(marked), n_marked + len(rx))
        finally:
            self.protect(NO_GROUP)
            self.vapi.es_protect_nhg_del(nhg_id=6)
            self.l3_vni_decap_del(decap)
            neighbor.remove_vpp_config()
            # the address held IPv6 on: it goes with it
            self.bvi0.unconfig_ip6()

    def test_intf_enable(self):
        """Enabling an interface again adds the nodes once, and restores them"""
        self.protect(admin=self.admin.ES_PROTECT_ADMIN_PROTECTION)
        pkts = self.flows(self.pg2, HOST_MAC, 4)
        enable = self.vapi.es_protect_intf_enable_disable
        enable(sw_if_index=self.pg1.sw_if_index, enable=True)
        self.send_and_expect(self.pg2, pkts, self.pg0)

        # one disable takes them off
        enable(sw_if_index=self.pg1.sw_if_index, enable=False)
        try:
            self.send_and_expect(self.pg2, pkts, self.pg1)
        finally:
            enable(sw_if_index=self.pg1.sw_if_index, enable=True)
        self.send_and_expect(self.pg2, pkts, self.pg0)

        # leaving the bridge domain clears the interface's L2 feature bits
        self.vapi.sw_interface_set_l2_bridge(
            rx_sw_if_index=self.pg1.sw_if_index, bd_id=BD, enable=0
        )
        self.vapi.sw_interface_set_l2_bridge(rx_sw_if_index=self.pg1.sw_if_index, bd_id=BD)
        self.vapi.l2fib_add_del(
            mac=HOST_MAC, bd_id=BD, sw_if_index=self.pg1.sw_if_index, static_mac=1
        )
        self.send_and_expect(self.pg2, pkts, self.pg1)
        enable(sw_if_index=self.pg1.sw_if_index, enable=True)
        self.send_and_expect(self.pg2, pkts, self.pg0)

    def test_ip6_underlay(self):
        """Software mode: IPv6 remote VTEPs"""
        peers6 = [h.ip6 for h in self.pg0.remote_hosts[1:3]]
        self.vapi.es_protect_nhg_set(
            nhg_id=6, n_peers=2, peers=self.make_peers(self.pg0.local_ip6, peers6)
        )
        try:
            self.protect(nhg_id=6, admin=self.admin.ES_PROTECT_ADMIN_PROTECTION)
            pkts = self.flows(self.pg2, HOST_MAC)
            rx = self.send_and_expect(self.pg2, pkts, self.pg0)
            self.assertEqual(
                self.check_encap(rx, L2_VNI, sent=pkts, peers=peers6, ip6=True),
                set(peers6),
            )
        finally:
            self.protect(NO_GROUP)
            self.vapi.es_protect_nhg_del(nhg_id=6)

    def test_hardware_protection(self):
        """Hardware mode: the port's failure and recovery switch the path"""
        self.vapi.want_es_protect_events(enable=True, pid=os.getpid())
        try:
            self.assertEqual(
                self.protect(mode=self.mode.ES_PROTECT_MODE_HARDWARE),
                self.enum.ES_PROTECT_STATE_PRIMARY,
            )
            pkts = self.flows(self.pg2, HOST_MAC)
            self.send_and_expect(self.pg2, pkts, self.pg1)

            self.pg1.admin_down()
            ev = self.vapi.wait_for_event(2, "es_protect_event")
            self.assertEqual(ev.sw_if_index, self.pg1.sw_if_index)
            self.assertEqual(ev.previous_state, self.enum.ES_PROTECT_STATE_PRIMARY)
            self.assertEqual(ev.current_state, self.enum.ES_PROTECT_STATE_PROTECTION)
            self.assertEqual(ev.reason, self.reason.ES_PROTECT_REASON_PRIMARY_FAILURE)
            self.assertEqual(
                self.state(), (self.enum.ES_PROTECT_STATE_PROTECTION, False)
            )
            rx = self.send_and_expect(self.pg2, pkts, self.pg0)
            self.check_encap(rx, L2_VNI, sent=pkts)

            self.pg1.admin_up()
            ev = self.vapi.wait_for_event(2, "es_protect_event")
            self.assertEqual(ev.previous_state, self.enum.ES_PROTECT_STATE_PROTECTION)
            self.assertEqual(ev.current_state, self.enum.ES_PROTECT_STATE_PRIMARY)
            self.assertEqual(ev.reason, self.reason.ES_PROTECT_REASON_PRIMARY_RECOVERY)
            self.assertEqual(self.state(), (self.enum.ES_PROTECT_STATE_PRIMARY, True))
            self.send_and_expect(self.pg2, pkts, self.pg1)
        finally:
            self.vapi.want_es_protect_events(enable=False, pid=os.getpid())

    def test_hardware_bond_member_down(self):
        """Hardware mode: a bond losing its last member switches the path"""
        bond = VppBondInterface(
            self, mode=VppEnum.vl_api_bond_mode_t.BOND_API_MODE_XOR
        )
        bond.add_vpp_config()
        bond.admin_up()
        bond.add_member_vpp_bond_interface(sw_if_index=self.pg5.sw_if_index)
        self.vapi.sw_interface_set_l2_bridge(rx_sw_if_index=bond.sw_if_index, bd_id=BD)
        self.vapi.l2fib_add_del(
            mac=BOND_HOST_MAC, bd_id=BD, sw_if_index=bond.sw_if_index, static_mac=1
        )
        self.vapi.es_protect_intf_enable_disable(
            sw_if_index=bond.sw_if_index, enable=True
        )
        self.vapi.want_es_protect_events(enable=True, pid=os.getpid())
        try:
            self.assertEqual(
                self.protect(mode=self.mode.ES_PROTECT_MODE_HARDWARE, itf=bond),
                self.enum.ES_PROTECT_STATE_PRIMARY,
            )
            pkts = self.flows(self.pg2, BOND_HOST_MAC)
            self.send_and_expect(self.pg2, pkts, self.pg5)

            self.pg5.admin_down()
            ev = self.vapi.wait_for_event(2, "es_protect_event")
            self.assertEqual(ev.sw_if_index, bond.sw_if_index)
            self.assertEqual(ev.current_state, self.enum.ES_PROTECT_STATE_PROTECTION)
            self.assertEqual(ev.reason, self.reason.ES_PROTECT_REASON_PRIMARY_FAILURE)
            self.assertEqual(
                self.state(bond), (self.enum.ES_PROTECT_STATE_PROTECTION, False)
            )
            rx = self.send_and_expect(self.pg2, pkts, self.pg0)
            self.check_encap(rx, L2_VNI, sent=pkts)

            self.pg5.admin_up()
            ev = self.vapi.wait_for_event(2, "es_protect_event")
            self.assertEqual(ev.current_state, self.enum.ES_PROTECT_STATE_PRIMARY)
            self.assertEqual(ev.reason, self.reason.ES_PROTECT_REASON_PRIMARY_RECOVERY)
            self.assertEqual(self.state(bond), (self.enum.ES_PROTECT_STATE_PRIMARY, True))
            self.send_and_expect(self.pg2, pkts, self.pg5)
        finally:
            self.vapi.want_es_protect_events(enable=False, pid=os.getpid())
            self.pg5.admin_up()
            self.vapi.l2fib_add_del(
                mac=BOND_HOST_MAC, bd_id=BD, sw_if_index=bond.sw_if_index, is_add=0
            )
            self.vapi.sw_interface_set_l2_bridge(
                rx_sw_if_index=bond.sw_if_index, bd_id=BD, enable=0
            )
            bond.detach_vpp_bond_interface(sw_if_index=self.pg5.sw_if_index)
            bond.remove_vpp_config()
        # the plugin forgets a deleted interface
        show = self.vapi.cli("show es-protect")
        self.assertNotIn("BondEthernet", show)
        self.assertNotIn("DELETED", show)

    def test_hardware_wait_to_restore(self):
        """Hardware mode: recovery waits for the wait to restore time"""
        self.vapi.want_es_protect_events(enable=True, pid=os.getpid())
        try:
            self.protect(mode=self.mode.ES_PROTECT_MODE_HARDWARE, wtr_ms=1000)
            self.pg1.admin_down()
            self.vapi.wait_for_event(2, "es_protect_event")
            self.pg1.admin_up()
            self.assertEqual(
                self.state(), (self.enum.ES_PROTECT_STATE_PROTECTION, True)
            )
            ev = self.vapi.wait_for_event(3, "es_protect_event")
            self.assertEqual(ev.current_state, self.enum.ES_PROTECT_STATE_PRIMARY)
            self.assertEqual(ev.reason, self.reason.ES_PROTECT_REASON_PRIMARY_RECOVERY)
            self.assertEqual(self.state(), (self.enum.ES_PROTECT_STATE_PRIMARY, True))

            # a failure during the wait cancels the restore
            self.pg1.admin_down()
            self.vapi.wait_for_event(2, "es_protect_event")
            self.pg1.admin_up()
            self.pg1.admin_down()
            self.sleep(1.5)
            self.assertEqual(
                self.state(), (self.enum.ES_PROTECT_STATE_PROTECTION, False)
            )
            self.assertEqual(self.vapi.collect_events(), [])
            self.pg1.admin_up()
            ev = self.vapi.wait_for_event(3, "es_protect_event")
            self.assertEqual(ev.current_state, self.enum.ES_PROTECT_STATE_PRIMARY)
        finally:
            self.vapi.want_es_protect_events(enable=False, pid=os.getpid())

    def test_hardware_non_revertive(self):
        """Hardware mode, non-revertive: the control plane moves traffic back"""
        self.vapi.want_es_protect_events(enable=True, pid=os.getpid())
        try:
            self.protect(mode=self.mode.ES_PROTECT_MODE_HARDWARE, revertive=False)
            self.pg1.admin_down()
            self.vapi.wait_for_event(2, "es_protect_event")
            self.pg1.admin_up()
            self.sleep(0.5)
            self.assertEqual(
                self.state(), (self.enum.ES_PROTECT_STATE_PROTECTION, True)
            )
            self.assertEqual(
                self.protect(
                    mode=self.mode.ES_PROTECT_MODE_HARDWARE,
                    admin=self.admin.ES_PROTECT_ADMIN_PRIMARY,
                    revertive=False,
                ),
                self.enum.ES_PROTECT_STATE_PRIMARY,
            )
            self.assertEqual(
                self.protect(
                    mode=self.mode.ES_PROTECT_MODE_HARDWARE,
                    admin=self.admin.ES_PROTECT_ADMIN_AUTO,
                    revertive=False,
                ),
                self.enum.ES_PROTECT_STATE_PRIMARY,
            )
            # admin changes report through the reply, not events
            self.assertEqual(self.vapi.collect_events(), [])
            self.send_and_expect(self.pg2, self.flows(self.pg2, HOST_MAC), self.pg1)
        finally:
            self.vapi.want_es_protect_events(enable=False, pid=os.getpid())

    def test_hardware_admin_control(self):
        """Hardware mode: admin control holds the path through failures"""
        self.vapi.want_es_protect_events(enable=True, pid=os.getpid())
        try:
            self.protect(
                mode=self.mode.ES_PROTECT_MODE_HARDWARE,
                admin=self.admin.ES_PROTECT_ADMIN_PRIMARY,
            )
            self.pg1.admin_down()
            self.sleep(0.2)
            self.assertEqual(self.state(), (self.enum.ES_PROTECT_STATE_PRIMARY, False))
            self.pg1.admin_up()
            self.assertEqual(
                self.protect(
                    mode=self.mode.ES_PROTECT_MODE_HARDWARE,
                    admin=self.admin.ES_PROTECT_ADMIN_PROTECTION,
                ),
                self.enum.ES_PROTECT_STATE_PROTECTION,
            )
            self.sleep(0.2)
            self.assertEqual(self.vapi.collect_events(), [])
        finally:
            self.vapi.want_es_protect_events(enable=False, pid=os.getpid())

    def test_config_errors(self):
        """Invalid configurations are refused"""
        # forcing PROTECTION needs a protection group
        with self.vapi.assert_negative_api_retval():
            self.protect(NO_GROUP, admin=self.admin.ES_PROTECT_ADMIN_PROTECTION)
        with self.vapi.assert_negative_api_retval():
            self.protect(nhg_id=99)
        # a group in use stays
        self.protect()
        with self.vapi.assert_negative_api_retval():
            self.vapi.es_protect_nhg_del(nhg_id=1)
        with self.vapi.assert_negative_api_retval():
            self.vapi.es_protect_nhg_del(nhg_id=99)
        # a peer's addresses are of one family
        with self.vapi.assert_negative_api_retval():
            self.vapi.es_protect_nhg_set(
                nhg_id=7,
                n_peers=1,
                peers=[
                    {
                        "src": self.vtep,
                        "dst": self.pg0.remote_ip6,
                        "udp_port": VXLAN_PORT,
                        "rmac": PEER_RMACS[0],
                    }
                ],
            )
        self.assertEqual(self.state(), (self.enum.ES_PROTECT_STATE_PRIMARY, True))

    def test_bd_delete(self):
        """Deleting a bridge domain's VNIs keeps the others'"""
        for bd, vni in ((30, 3000), (40, 4000)):
            self.vapi.es_protect_bd_set(
                is_add=True, bd_id=bd, l2_vni=vni, l3_vni=0, local_rmac=LOCAL_RMAC
            )
        self.vapi.es_protect_bd_set(
            is_add=False, bd_id=30, l2_vni=0, l3_vni=0, local_rmac=LOCAL_RMAC
        )
        show = self.vapi.cli("show es-protect")
        self.assertNotIn("bd 30:", show)
        self.assertIn("bd 40: l2-vni 4000 ", show)
        self.assertIn("bd %d: l2-vni %d l3-vni %d " % (BD, L2_VNI, L3_VNI), show)
        self.assertIn("bd %d: l2-vni %d " % (BD_TAGGED, L2_VNI_TAGGED), show)

        self.vapi.es_protect_bd_set(
            is_add=False, bd_id=40, l2_vni=0, l3_vni=0, local_rmac=LOCAL_RMAC
        )
        with self.vapi.assert_negative_api_retval():
            self.vapi.es_protect_bd_set(
                is_add=False, bd_id=40, l2_vni=0, l3_vni=0, local_rmac=LOCAL_RMAC
            )
        show = self.vapi.cli("show es-protect")
        self.assertNotIn("bd 40:", show)
        self.assertIn("bd %d: l2-vni %d l3-vni %d " % (BD, L2_VNI, L3_VNI), show)

    def test_designated_forwarder(self):
        """DF: a non-DF port drops tunnel-terminated BUM only"""
        self.vapi.es_protect_port_drop_set(
            sw_if_index=self.pg1.sw_if_index, tunnel_term_bum_tx_drop=True
        )
        bum = self.from_peer(self.peers[0], L2_VNI, self.bcast())
        rx = self.send_and_expect(self.pg0, [bum], self.pg2)
        self.pg1.assert_nothing_captured(remark="non-DF port")

        # local BUM and tunnel-terminated unicast still go out
        self.send_and_expect(self.pg2, [self.bcast()], self.pg1)
        uc = self.from_peer(self.peers[0], L2_VNI, self.flows(self.pg2, HOST_MAC, 1)[0])
        self.send_and_expect(self.pg0, [uc], self.pg1)

        # DF of one VLAN member only
        self.vapi.es_protect_port_drop_set(sw_if_index=self.pg1.sw_if_index)
        self.vapi.es_protect_port_drop_set(
            sw_if_index=self.sub20.sw_if_index,
            is_vlan_member=True,
            tunnel_term_bum_tx_drop=True,
        )
        self.send_and_expect(self.pg0, [bum], self.pg1)
        bum20 = self.from_peer(self.peers[0], L2_VNI_TAGGED, self.bcast())
        self.send_and_expect(self.pg0, [bum20], self.pg3)
        self.pg1.assert_nothing_captured(remark="non-DF VLAN member")
        self.assertGreater(
            self.errors("/err/es-protect-l2-out-ip4/tunnel-terminated BUM, not the DF"),
            0,
        )

    def test_split_horizon(self):
        """Split horizon: BUM from a peer of the ES does not go back to it"""
        self.vapi.es_protect_port_isolation_set(
            sw_if_index=self.pg1.sw_if_index, n_peers=1, peers=[self.peers[0]]
        )
        bum = self.from_peer(self.peers[0], L2_VNI, self.bcast())
        self.send_and_expect(self.pg0, [bum], self.pg2)
        self.pg1.assert_nothing_captured(remark="isolated from the peer")

        bum = self.from_peer(self.peers[1], L2_VNI, self.bcast())
        self.send_and_expect(self.pg0, [bum], self.pg1)

        uc = self.from_peer(self.peers[0], L2_VNI, self.flows(self.pg2, HOST_MAC, 1)[0])
        self.send_and_expect(self.pg0, [uc], self.pg1)

        # tagged members take the port's isolation
        bum20 = self.from_peer(self.peers[0], L2_VNI_TAGGED, self.bcast())
        self.send_and_expect(self.pg0, [bum20], self.pg3)
        self.pg1.assert_nothing_captured(remark="tagged member, isolated")

    def test_unknown_unicast_df(self):
        """DF and split horizon: unknown unicast is BUM"""
        uu = self.from_peer(
            self.peers[0], L2_VNI, self.flows(self.pg2, UNKNOWN_MAC, 1)[0]
        )
        self.vapi.es_protect_port_drop_set(
            sw_if_index=self.pg1.sw_if_index, tunnel_term_bum_tx_drop=True
        )
        self.send_and_expect(self.pg0, [uu], self.pg2)
        self.pg1.assert_nothing_captured(remark="non-DF port")

        # an entry l2-fwd finds stale floods too
        learn = VppEnum.vl_api_bd_flags_t.BRIDGE_API_FLAG_LEARN
        self.vapi.bridge_flags(bd_id=BD, is_set=1, flags=learn)
        try:
            self.send_and_expect(
                self.pg1,
                [
                    Ether(src=LEARNED_MAC, dst="ff:ff:ff:ff:ff:ff")
                    / IP()
                    / UDP()
                    / Raw(b"x" * 64)
                ],
                self.pg2,
            )
            to_learned = self.from_peer(
                self.peers[0], L2_VNI, self.flows(self.pg2, LEARNED_MAC, 1)[0]
            )
            self.send_and_expect(self.pg0, [to_learned], self.pg1)
            self.vapi.l2fib_flush_int(sw_if_index=self.pg1.sw_if_index)
            self.send_and_expect(self.pg0, [to_learned], self.pg2)
            self.pg1.assert_nothing_captured(remark="non-DF port, stale entry")
        finally:
            self.vapi.bridge_flags(bd_id=BD, is_set=0, flags=learn)
            self.vapi.l2fib_flush_bd(bd_id=BD)

        # split horizon
        self.vapi.es_protect_port_drop_set(sw_if_index=self.pg1.sw_if_index)
        self.vapi.es_protect_port_isolation_set(
            sw_if_index=self.pg1.sw_if_index, n_peers=1, peers=[self.peers[0]]
        )
        self.send_and_expect(self.pg0, [uu], self.pg2)
        self.pg1.assert_nothing_captured(remark="isolated from the peer")
        uu1 = self.from_peer(
            self.peers[1], L2_VNI, self.flows(self.pg2, UNKNOWN_MAC, 1)[0]
        )
        self.send_and_expect(self.pg0, [uu1], self.pg1)

    def test_rx_tx_drop(self):
        """Single-active: rx and tx drop"""
        to_port = self.flows(self.pg2, HOST_MAC, 4)
        from_port = [
            Ether(src=HOST_MAC, dst="ff:ff:ff:ff:ff:ff") / IP() / UDP() / Raw(b"x" * 64)
        ]

        self.vapi.es_protect_port_drop_set(
            sw_if_index=self.pg1.sw_if_index, rx_drop=True
        )
        self.send_and_assert_no_replies(self.pg1, from_port)
        self.send_and_expect(self.pg2, to_port, self.pg1)

        self.vapi.es_protect_port_drop_set(
            sw_if_index=self.pg1.sw_if_index, tx_drop=True
        )
        self.send_and_assert_no_replies(self.pg2, to_port)
        self.send_and_expect(self.pg1, from_port, self.pg2)

        # a VLAN member's own controls
        self.vapi.es_protect_port_drop_set(sw_if_index=self.pg1.sw_if_index)
        self.vapi.es_protect_port_drop_set(
            sw_if_index=self.sub20.sw_if_index, is_vlan_member=True, tx_drop=True
        )
        self.send_and_expect(self.pg2, to_port, self.pg1)
        self.send_and_assert_no_replies(
            self.pg3, self.flows(self.pg3, HOST_MAC_TAGGED, 4)
        )

    def test_group_interface(self):
        """Remote VTEP group: known unicast goes to a member, BUM does not"""
        reply = self.vapi.es_protect_group_if_create(nhg_id=1, bd_id=BD)
        group = reply.sw_if_index
        self.assertEqual(
            self.vapi.es_protect_group_if_create(nhg_id=1, bd_id=BD).sw_if_index,
            group,
        )
        self.vapi.sw_interface_set_l2_bridge(rx_sw_if_index=group, bd_id=BD, shg=1)
        self.vapi.l2fib_add_del(
            mac=REMOTE_MAC, bd_id=BD, sw_if_index=group, static_mac=1
        )
        try:
            pkts = self.flows(self.pg2, REMOTE_MAC)
            rx = self.send_and_expect(self.pg2, pkts, self.pg0)
            self.assertEqual(
                self.check_encap(rx, L2_VNI, sent=pkts), set(self.peers)
            )

            # BUM: one copy per remote VTEP tunnel, none from the group
            rx = self.send_and_expect(self.pg2, [self.bcast()], self.pg0, n_rx=2)
            self.assertEqual(len({p[IP].dst for p in rx}), 2)

            # and so for unknown unicast
            rx = self.send_and_expect(
                self.pg2, self.flows(self.pg2, UNKNOWN_MAC, 1), self.pg0, n_rx=2
            )
            self.assertEqual(len({p[IP].dst for p in rx}), 2)

            # the group is in use
            with self.vapi.assert_negative_api_retval():
                self.vapi.es_protect_nhg_del(nhg_id=1)
        finally:
            self.vapi.l2fib_add_del(
                mac=REMOTE_MAC, bd_id=BD, sw_if_index=group, is_add=0
            )
            self.vapi.sw_interface_set_l2_bridge(
                rx_sw_if_index=group, bd_id=BD, enable=0
            )
            self.vapi.es_protect_group_if_delete(sw_if_index=group)
        with self.vapi.assert_negative_api_retval():
            self.vapi.es_protect_group_if_delete(sw_if_index=group)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)

# EVPN multihoming on SONiC-VPP: handover notes

Status on 2026-12-01, from Tamer Ahmed to Aaron Bernardino.

This branch gives SONiC-VPP the data plane of EVPN multihoming as the SONiC
HLDs and the SAI EVPN-MH model define it:

- HLDs: [SONiC#2556](https://github.com/sonic-net/SONiC/pull/2556) (BridgePort
  Protection Group for EVPN L3 multihoming, merged) and
  [SONiC#2576](https://github.com/sonic-net/SONiC/pull/2576) (its FRR HLD).
- SAI: [SAI#2084](https://github.com/opencomputeproject/SAI/pull/2084) (EVPN
  multihoming) and [SAI#2332](https://github.com/opencomputeproject/SAI/pull/2332)
  (fast reroute for L3 VNI routed traffic), both merged and in sonic-sairedis's SAI.

It runs on the EVPN multihoming control plane that is being upstreamed
separately (FRR, frrcfgd, SWSS; see [Dependencies](#dependencies)). It works
end to end on a local KVM pair of leaves: a link cut loses at most 0.23 s of
traffic, with one IPv6 exception (open item 1).

## Branches

All branches are on the tahmed-dev forks. The buildimage branch pins the
others, and its `.gitmodules` fetches them from the forks.

| Repository | Branch | Base | Our commits |
|---|---|---|---|
| [sonic-buildimage](https://github.com/tahmed-dev/sonic-buildimage/tree/tahmed/combined-vpp-1201) | `tahmed/combined-vpp-1201` | `tahmed/combined-cisco-1130` (master a6e63eae42 and the EVPN-MH PRs in flight) | submodule pins, `.gitmodules` |
| [sonic-platform-vpp](https://github.com/tahmed-dev/sonic-platform-vpp/tree/tahmed/combined-vpp-1201) | `tahmed/combined-vpp-1201` | ba7ae9b1d9 (what buildimage master pinned on 11-30) | 6, and this file |
| [sonic-sairedis](https://github.com/tahmed-dev/sonic-sairedis/tree/tahmed/combined-vpp-1201) | `tahmed/combined-vpp-1201` | ffba5a17e6 (master on 11-30) | 5 |
| [sonic-swss](https://github.com/tahmed-dev/sonic-swss/tree/tahmed/combined-vpp-1201) | `tahmed/combined-vpp-1201` | `tahmed/combined-1130` 141bc3a6be (master 86cc0e8ff3, swss#5070, swss#4907, lab commits) | 3 |
| sonic-swss-common, sonic-utilities, sonic-linux-kernel | `tahmed/combined-1130` | master | lab commits of the combined branch, nothing VPP-specific |

Every commit of sonic-platform-vpp and sonic-sairedis also applies cleanly to
master as of 12-01, as does the sonic-swss fdborch commit. The two bpprotorch
commits need sonic-net/sonic-swss#5070.

### sonic-platform-vpp

- 7bea4ba `vpp: add es_protect plugin for EVPN multihoming`: the plugin, its
  VPP tests, and its line in both `startup.conf` templates.
- e100e5a `vpp: stop a socket client read on EOF or timeout`: VPP patch 0030.
  saivpp spun at 100% CPU when VPP closed the API socket during a reply.
- 9074749 `vpp: version the VPP debs of the EVPN multihoming branch`.
- 84f0b07 `[docker-syncd-vpp]: Give a legacy e1000 one TX queue and size the
  buffer pool to its rings`: VPP stopped sending on VMs with e1000 NICs and a
  worker.
- ada0589 `vpp: es_protect: keep a frame from an ES peer on the port`: two ES
  peers on the protection path sent routed frames to each other until their
  TTL ran out.
- 95b63e1 `[vpp_init]: Poll the DPDK ports' link state every 100 ms`: VPP
  noticed a link failure only at its 3 s link poll, which cost up to 2.25 s
  of traffic. `VPP_LINK_POLL_INTERVAL` overrides the 0.1 s.

### sonic-sairedis

- c0bb3981 `[vpp] Implement the SAI EVPN multihoming model on the es_protect plugin`
- 7354e5cb `[vpp] Flush the MAC addresses of a LAG bridge port`
- 9307b6a0 `[meta/syncd] Support the bridge port HW protection switchover notification`
- c0b4c4ef `[vpp] Send the bridge port HW protection switchover notification`
- 0a762aa5 `[vpp] Program the FDB entries of a LAG bridge port`

### sonic-swss

- 11632de1 `[fdborch]: Keep a synced MAC's static entry when a flush removes its learned half`
- ace5f623 `[bpprotorch]: Record the bridge port HW protection switchover notification`
- 4ec684f4 `[bpprotorch]: Return a port that never switched over to its primary path`

The commit messages explain each change in full.

## Design

Three layers, from the bottom up.

**The es_protect plugin of VPP** ([vppbld/plugins/src/es_protect](../vppbld/plugins/src/es_protect),
API in [es_protect.api](../vppbld/plugins/src/es_protect/es_protect.api)) does
the forwarding:

- Remote VTEP groups: an L2 interface per group and bridge domain sends known
  unicast to a member VTEP, chosen by flow hash
  (`SAI_BRIDGE_PORT_TYPE_BRIDGE_PORT_NEXT_HOP_GROUP`).
- Bridge port protection: unicast for a port (a bond) goes to its protection
  group while the committed path is PROTECTION. Bridged frames go in the bridge
  domain's L2 VNI. Routed frames (from its BVI) go in its L3 VNI to the peer's
  router MAC. Software mode follows the admin mode. Hardware mode follows the
  port's link and admin state, with revertive and wait-to-restore, and raises
  an event for each switchover.
- Designated forwarder and split horizon for tunnel-terminated BUM (unknown
  unicast included), and single-active rx / tx drop of a port or VLAN member.
- Loops: the protection path drops BUM, which the flood list already carries
  to the ES peers. A frame from an ES peer, bridged or routed, stays on the port
  (sent if the port is up, dropped if it is down), so a frame reaches an ES
  peer at most once. Nodes on the IPv4 / IPv6 unicast arcs of every BVI mark a
  routed frame with the peer it came from (the outer source the VXLAN decap
  leaves in the buffer).
- The output nodes sit on the L2 output feature arcs, which run before
  l2-output drops the frames of a port that is down.

**saivpp** (sonic-sairedis `vslib/vpp`, mainly `SwitchVppEvpnMh.cpp`) maps the SAI
EVPN-MH objects onto the plugin: next hop groups of type BRIDGE_PORT,
bridge port protection (group, mode, admin mode, revertive, wait-to-restore,
state), DF, rx / tx drop, isolation groups, and the FDB entries of remote MACs
and of LAG bridge ports. After a change that bears on EVPN multihoming it
brings the plugin in line with the object store. Without the plugin the
attributes report not implemented. A hardware switchover in the plugin updates
`SAI_BRIDGE_PORT_ATTR_BRIDGE_PORT_PROTECTION_STATE` and sends the switchover
notification (`SAI_SWITCH_ATTR_BRIDGE_PORT_HW_PROTECTION_SWITCHOVER_NOTIFY`),
which meta and syncd now carry to SWSS.

**The control plane**: FRR binds each protected PortChannel's protection group
(`evpn mh bridge-port-protection`, from zebra.conf or frrcfgd), and bpProtOrch
(SWSS, sonic-net/sonic-swss#5070) programs the SAI. Protection is on for a
PortChannel Ethernet Segment when it has a `BRIDGE_PORT_PROTECTION` row, for
FRR and SWSS alike (sonic-net/sonic-buildimage#30586, sonic-net/sonic-swss#5070).
An empty row means the HLD defaults. SWSS supports software mode only, so
bpProtOrch picks the path; the plugin's hardware mode and the switchover
notification are built and unit tested, and await a SWSS hardware mode.

## Building

```sh
git clone -b tahmed/combined-vpp-1201 https://github.com/tahmed-dev/sonic-buildimage.git
cd sonic-buildimage
make init
make configure PLATFORM=vpp
make SONIC_BUILD_JOBS=2 target/sonic-vpp.img.gz
```

Things that bit us:

- **The VPP debs rebuild only when [rules/vpp.mk](../rules/vpp.mk) or
  `rules/vpp.dep` changes**: their dependency list leaves out `vppbld/`. After
  changing the plugin or a VPP patch, bump the `VPP_VERSION` suffix (now
  `2606-0.29.mh2`), as vpp.mk says. Otherwise the build keeps the old debs in
  `target/debs`, takes them from the dpkg cache, or downloads pre-built debs
  of the same version.
- With `SONIC_DPKG_CACHE_METHOD` set, a new submodule pin does not rebuild a deb
  already in `target/debs`: delete it first. `target/docker-syncd-vpp.gz` has an
  empty cache key: delete it to rebuild it.
- VPP's own build runs `make -j$(nproc)` and ignores `SONIC_CONFIG_MAKE_JOBS`.
  On a shared host, cap the slave container: `docker update --cpus=8 <container>`.
- To iterate on the plugin without an image build, use a VPP tree at
  [vppbld/vpp_version](../vppbld/vpp_version) with
  [vppbld/patches/series](../vppbld/patches/series) applied in order and
  `vppbld/plugins/src/*` copied into `src/plugins/`. Then, in a
  sonic-slave-trixie container:

  ```sh
  export MAKE_PARALLEL_JOBS=8
  make pkg-deb      # the debs, e.g. vpp-dev for building saivpp
  make test TEST=test_es_protect EXTERN_TESTS=<platform-vpp>/vppbld/plugins/tests TEST_JOBS=1
  ```

  Use the release build: the debug build asserts in `show run`.

## Tests

### Unit tests

- es_protect (VPP's test framework, as above): 23 tests in
  [test_es_protect.py](../vppbld/plugins/tests/es_protect/test_es_protect.py).
- sonic-sairedis, in a sonic-slave-trixie container with the VPP debs (vpp-dev
  and the plugins) installed:
  `./autogen.sh && ./configure --disable-static --disable-python2 --with-sai=vs && make && make check TESTS=`.
  Then run `unittest/vslib/tests --gtest_filter='-SaiUnittests.*:Sai.*'`
  (those two suites hang in a container), `unittest/vslib/sai_vpp_xlate_tests`,
  and the `tests` binaries of `unittest/{meta,syncd,lib,proxylib}`. The syncd
  tests need a redis on `/var/run/redis/redis.sock`.
  `AttrVersionChecker.isSufficientVersion` fails if SAI was copied without its
  `.git`, and `ServerSai.stats_st_capability_query` aborts if stdin is
  `/dev/null`: both are the environment.
- sonic-swss mock tests: install the image build's trixie debs (libswsscommon,
  libsairedis, libsaimetadata, libsaivs and their -dev, libdashapi, libnl,
  libyang), then build and run `tests/mock_tests/tests` after `ulimit -n 65536`:
  with 1024 open files the suite runs out of timer fds and crashes.

### The KVM test bed

A local topology of SONiC-VPP VMs that mirrors the 8122X lab's pure-L3 ES pair.
Its scripts live outside the repositories; ask Tamer for them.

```
               spine (container: FRR, AS 65200)
                |                          |
         PortChannel101             PortChannel101
       leaf1 (VM, AS 65100)       leaf2 (VM, AS 65100)
     PortChannel1 \                    / PortChannel1
                    h1 (netns, bond0)
     PortChannel2 \                    / PortChannel2
                    h2 (netns, bond0)
```

- Each leaf is a qemu VM (4 vCPU, 8 GB) booting `target/sonic-vpp.img.gz`.
  Data NICs are TAPs moved into the spine's or host's network namespace, so
  each link is point to point (a Linux bridge would drop the LACPDUs).
  `DATA_NIC=e1000` switches the NIC model from virtio-net.
- The leaves are configured like the lab DUTs: DEVICE_METADATA subtype
  L3EvpnMH, L3 VNI 10200 only (VTEPs 10.1.0.32 and 10.1.0.33), ES PortChannel1
  and PortChannel2 (type 3, ESI AUTO, LACP fallback, a shared system MAC), and
  EVPN_MH_GLOBAL timers 5 / 5 / 30. Each ES PortChannel has a
  `BRIDGE_PORT_PROTECTION` row, empty by default or revertive. An option adds
  an L2 VNI to Vlan1000 (symmetric IRB): the ESs then get DF election and split
  horizon instead of protection.
- Checks: health (PortChannels, BGP, ES, the hosts' bonds, the plugin's
  state); h1 to h2 pings over IPv4 and IPv6; a failover check that cuts one
  leaf's link to a host while the other host pings it every 10 ms, then
  restores it; FDB and pin dumps; `sonic-clear fdb`; protection state; loading
  or leaving out the plugin; and admin pins (PRIMARY / PROTECTION / AUTO, or
  removing the row).
- The failover matrix runs that check 16 times: IPv4 and IPv6, either leaf,
  either host, twice.

## Results

On image `tahmed_combined-vpp-1201.0-94e481c480`, built from this branch on
12-01 (94e481c480; the pushed head da7a498a4b changes only `.gitmodules`):

- es_protect: 23 / 23.
- sonic-sairedis: vslib 606, meta 398, lib 150 and proxylib 22 pass; syncd 251
  of 252 (the `AttrVersionChecker` case above); `sai_vpp_xlate_tests` passes.
- sonic-swss mock tests: 1960 of 1977 pass and none fail. The other 17, the
  native-mode protection suites, are skipped by design, as before. The tests
  that the three commits add all pass.
- KVM, with e1000 NICs and revertive rows, as on 11-24:
  - Health: both segments are up, with the peer leaf as their protection group
    and both FRR and SWSS protecting them, and the switchover notification is
    registered. h1 and h2 ping each other over IPv4 and IPv6.
  - Pins: pings pass with PortChannel1 pinned to PROTECTION on one leaf, then on
    both. With both, each frame crosses to the peer once and the peer keeps it
    on its port (es_protect's "from an ES peer, not redirected"), where it used
    to loop. Back on AUTO, both return to the primary path.
  - `sonic-clear fdb`: the control plane's MAC pins come back (the fdborch fix),
    and VPP has them on the bonds.
  - Failover matrix: every IPv4 cut lost at most 0.20 s. Every IPv6 cut lost
    at most 0.23 s while the hosts reached each other through the anycast
    gateway MAC; two lost 13 s, until the link came back (open item 1).

The image of 11-24 (the same changes on the older base) lost at most 0.19 s
over the matrix, with VPP's buffers steady at about 3460 free of 21839.

## Open items

1. **IPv6 between two hosts of a subnet can lose its protection.** The hosts
   reach each other through the anycast gateway MAC (proxy ARP and ND), so a
   leaf routes their traffic, and routed traffic is what bridge-port protection
   redirects without an L2 VNI. For IPv4 that always held. For IPv6, a host
   twice ended up with the other host's own MAC, each time during a cut of the
   other host's link while it pinged that host. From then on their IPv6 traffic
   is bridged in Vlan1000, and a later cut of that host's link loses the traffic
   until the link returns (13 s in the matrix). Flushing the hosts' IPv6
   neighbors brings the gateway MAC back.
   Ruled out so far: VPP punts multicast ND instead of flooding it (a capture of
   a fresh resolution showed no ND between the hosts), and the leaves' kernel
   bridge drops bridged multicast (ebtables). Which packet carries the host's
   MAC is not identified yet. The 11-24 matrix did not hit this.
2. **2.6 s loss in a non-revertive double failure** (seen on 11-24): a leaf's
   port stays on the protection path (non-revertive), then the other leaf's link
   to the same host is cut. There is no loop, but traffic stops for 2.6 s. Not
   traced yet.
3. **About 0.1 s loss when a link comes back**: each cut of the matrix also
   lost 9 to 11 pings at the restore. Not traced yet.
4. **A `BRIDGE_PORT_PROTECTION` change at runtime does not reach FRR in bgpcfgd
   mode** (`docker_routing_config_mode` separated, as in the lab): zebra.conf
   renders `evpn mh bridge-port-protection` only when FRR starts. frrcfgd handles
   it at runtime. SWSS follows at once, so the two disagree until FRR restarts.
5. **SWSS keeps a down port's MACs whenever its row exists**, even when FRR never
   bound the segment (an ES with an L2 VNI) or the SAI could not attach
   protection, which black-holes the port's hosts until the link returns. The
   earlier version of this branch flushed unless protection was attached in the
   SAI. That is a review point for sonic-net/sonic-swss#5070, not raised yet.
6. **sonic-sairedis Bazel CI**: before an upstream PR, add
   `vpp/SwitchVppEvpnMh.cpp` to `vslib/BUILD.bazel`,
   `NotificationBridgePortHwProtectionSwitchover.cpp` to `meta/BUILD.bazel` and
   its test to `unittest/meta/BUILD.bazel`, and regenerate
   `bazel/ci/expected_no_vpp_sources.json`. The Make build, which the image
   uses, has them.
7. **Hardware mode**: the plugin and saivpp implement it, but SWSS (YANG and
   bpProtOrch) accepts only SOFTWARE.
8. **Upstream reports we drafted but never posted**:
   - sonic-platform-vpp: VPP stops sending on a VM with e1000 NICs and a worker
     (fixed here by 84f0b07);
   - sonic-sairedis: `vpp_fdbentry_flush` reads a flush's `BV_ID` OID as a
     `u16`, so a flush by VLAN flushes the wrong VLAN or none, and a flush by
     bridge port and VLAN flushes all MACs (check against the current code
     first).

## Dependencies

The control plane is upstream work by others; this branch carries it through
`tahmed/combined-cisco-1130`:

- FRR: FRRouting/frr#23304 (EVPN L3 multihoming without an L2 VNI) through
  sonic-net/sonic-buildimage#30220; FRRouting/frr#24071 (bridge-port protection)
  through sonic-net/sonic-buildimage#30585; FRRouting/frr#24584 (L3MH port-down
  handoff) through sonic-net/sonic-buildimage#31131.
- Configuration: sonic-net/sonic-buildimage#30439 (bridge-port protection
  schema, FPM sender), #30586 (frrcfgd and zebra.conf from the policy), #31142
  (the L3MH down-peering timer).
- SWSS: sonic-net/sonic-swss#5070 (bridge-port protection orchestration),
  sonic-net/sonic-swss#4907 (split horizon).

To upstream this branch:

1. sonic-platform-vpp first, since saivpp builds against the plugin's API
   headers. The e1000 fix, the link poll and patch 0030 stand alone; the
   plugin, its version bump and the peer-frame fix go together.
2. sonic-sairedis: the meta / syncd notification stands alone; the saivpp
   commits need the plugin in the VPP debs.
3. sonic-swss: the fdborch fix stands alone; the two bpprotorch commits after
   sonic-net/sonic-swss#5070.
4. sonic-buildimage: submodule updates as those merge.

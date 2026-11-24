/*
 * Copyright (c) 2026 SONiC-VPP contributors
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef __included_es_protect_h__
#define __included_es_protect_h__

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ethernet/mac_address.h>
#include <vnet/l2/l2_input.h>
#include <vnet/l2/l2_output.h>
#include <vnet/l2/l2_fib.h>
#include <vnet/udp/udp_packet.h>
#include <vxlan/vxlan.h>
#include <vxlan/vxlan_packet.h>

typedef enum
{
  ES_PROTECT_MODE_SW = 0,
  ES_PROTECT_MODE_HW = 1,
} es_protect_mode_t;

typedef enum
{
  ES_PROTECT_ADMIN_AUTO_ = 0,
  ES_PROTECT_ADMIN_PRIMARY_ = 1,
  ES_PROTECT_ADMIN_PROTECTION_ = 2,
} es_protect_admin_t;

typedef enum
{
  ES_PROTECT_PATH_PRIMARY = 0,
  ES_PROTECT_PATH_PROTECTION = 1,
  ES_PROTECT_PATH_NA = 2,
} es_protect_path_t;

typedef enum
{
  ES_PROTECT_EV_PRIMARY_FAILURE = 0,
  ES_PROTECT_EV_PRIMARY_RECOVERY = 1,
  ES_PROTECT_EV_SWITCHOVER_FAILED = 2,
} es_protect_event_reason_t;

/* A remote VTEP: everything needed to build the VXLAN header to it */
typedef struct
{
  ip46_address_t src;
  ip46_address_t dst;
  u8 is_ip6;
  u16 udp_port; /* host order */
  mac_address_t rmac;
} es_protect_peer_t;

typedef struct
{
  u32 nhg_id;
  es_protect_peer_t *peers; /* vec */
} es_protect_nhg_t;

typedef struct
{
  u32 bd_id;
  u32 l2_vni;
  u32 l3_vni;
  mac_address_t local_rmac;
} es_protect_bd_t;

/* Controls of a bridge port (a port or bond), keyed by its sw_if_index */
typedef struct
{
  u8 in_use;

  /* protection */
  u32 nhg_id; /* ~0: none */
  u8 mode;
  u8 admin;
  u8 path; /* es_protect_path_t, committed */
  u8 revertive;
  u32 wtr_ms;
  f64 wtr_deadline; /* 0: not running */

  /* designated forwarder, single-active */
  u8 tt_bum_tx_drop;
  u8 rx_drop;
  u8 tx_drop;

  /* split horizon: remote VTEPs whose BUM does not egress here */
  ip46_address_t *isolated; /* vec */
} es_protect_port_t;

/* Controls of one VLAN member, keyed by its (sub-)interface */
typedef struct
{
  u8 tt_bum_tx_drop;
  u8 rx_drop;
  u8 tx_drop;
} es_protect_vlan_member_t;

typedef struct
{
  u32 sw_if_index;
  u32 hw_if_index;
  u32 nhg_id;
  u32 bd_id;
} es_protect_group_if_t;

typedef struct
{
  u32 client_index;
  u32 client_pid;
} es_protect_event_reg_t;

typedef struct
{
  es_protect_nhg_t *nhgs; /* pool */
  uword *nhg_by_id;	  /* nhg_id -> pool index */

  es_protect_bd_t *bds; /* pool */
  uword *bd_by_id;      /* bd_id -> pool index */

  es_protect_port_t *ports;	    /* vec, by sw_if_index */
  es_protect_vlan_member_t *vlan_members; /* vec, by sw_if_index */
  u32 *port_of;			    /* vec, by sw_if_index: its port, ~0 */

  es_protect_group_if_t *group_ifs; /* pool, by dev_instance */

  es_protect_event_reg_t *event_regs; /* pool */

  /* the ES peers' marks for routed frames, by mark; mark 0 is none */
  ip46_address_t *peer_marks; /* vec */
  u32 n_on_protection;	      /* ports on the protection path */

  /* the vxlan plugin, resolved once it is loaded */
  vxlan_main_t *vxm;
  u32 vxlan_dev_class_index;

  u32 wtr_process_node_index;
  u16 msg_id_base;
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;
} es_protect_main_t;

extern es_protect_main_t es_protect_main;
extern vlib_node_registration_t es_protect_group_output_node;
extern vnet_device_class_t es_protect_group_device_class;

/* control plane, es_protect.c */
int es_protect_nhg_set (u32 nhg_id, es_protect_peer_t *peers);
int es_protect_nhg_del (u32 nhg_id);
int es_protect_bd_set (u32 bd_id, int is_add, u32 l2_vni, u32 l3_vni,
		       const mac_address_t *local_rmac);
int es_protect_port_protection_set (u32 sw_if_index, u32 nhg_id, u8 mode,
				    u8 admin, u8 revertive, u32 wtr_ms,
				    u8 *path);
int es_protect_port_state_get (u32 sw_if_index, u8 *path, u8 *primary_up);
int es_protect_port_drop_set (u32 sw_if_index, int is_vlan_member,
			      u8 tt_bum_tx_drop, u8 rx_drop, u8 tx_drop);
int es_protect_port_isolation_set (u32 sw_if_index, ip46_address_t *peers);
int es_protect_intf_enable_disable (u32 sw_if_index, int enable);
int es_protect_group_if_create (u32 nhg_id, u32 bd_id, u32 *sw_if_indexp);
int es_protect_group_if_delete (u32 sw_if_index);
int es_protect_want_events (u32 client_index, u32 pid, int enable);
void es_protect_resolve_vxlan (void);
u8 *format_es_protect_path (u8 *s, va_list *args);

/* api, es_protect_api.c */
void es_protect_send_event (u32 sw_if_index, u8 previous, u8 current,
			    u8 reason);
clib_error_t *es_protect_api_hookup (vlib_main_t *vm);

/* the port whose controls apply to an interface of a bridge domain */
static_always_inline es_protect_port_t *
es_protect_port_of (es_protect_main_t *em, u32 sw_if_index)
{
  if (sw_if_index >= vec_len (em->port_of))
    return 0;
  u32 port = em->port_of[sw_if_index];
  if (port >= vec_len (em->ports) || !em->ports[port].in_use)
    return 0;
  return &em->ports[port];
}

static_always_inline es_protect_vlan_member_t *
es_protect_vlan_member_of (es_protect_main_t *em, u32 sw_if_index)
{
  if (sw_if_index >= vec_len (em->vlan_members))
    return 0;
  return &em->vlan_members[sw_if_index];
}

static_always_inline const es_protect_bd_t *
es_protect_bd_of (es_protect_main_t *em, u32 bd_id)
{
  uword *p = hash_get (em->bd_by_id, bd_id);
  return p ? pool_elt_at_index (em->bds, p[0]) : 0;
}

static_always_inline const es_protect_nhg_t *
es_protect_nhg_of (es_protect_main_t *em, u32 nhg_id)
{
  uword *p = hash_get (em->nhg_by_id, nhg_id);
  return p ? pool_elt_at_index (em->nhgs, p[0]) : 0;
}

/* The VXLAN tunnel an interface is, if it is one */
static_always_inline vxlan_tunnel_t *
es_protect_tunnel_of (es_protect_main_t *em, u32 sw_if_index)
{
  if (PREDICT_FALSE (em->vxm == 0))
    return 0;
  vnet_hw_interface_t *hi =
    vnet_get_sup_hw_interface_api_visible_or_null (em->vnet_main, sw_if_index);
  if (!hi || hi->dev_class_index != em->vxlan_dev_class_index)
    return 0;
  if (pool_is_free_index (em->vxm->tunnels, hi->dev_instance))
    return 0;
  return pool_elt_at_index (em->vxm->tunnels, hi->dev_instance);
}

/*
 * The VXLAN tunnel a frame came in on, if it was tunnel-terminated: the
 * remote VTEP is its destination.
 */
static_always_inline vxlan_tunnel_t *
es_protect_rx_tunnel (es_protect_main_t *em, vlib_buffer_t *b)
{
  return es_protect_tunnel_of (em, vnet_buffer (b)->sw_if_index[VLIB_RX]);
}

/*
 * Routing replaces the tunnel a frame came in on with the BVI it is routed
 * to, so the frame carries the ES peer it came from as a mark: an index of
 * peer_marks in a byte of vnet_buffer2 that no VPP code uses, valid while
 * the buffer flag is set. A buffer's flags are reset each time it is used,
 * the byte is not.
 */
#define ES_PROTECT_BUFFER_F_PEER VNET_BUFFER_F_AVAIL9
#define es_protect_buffer_mark(b) (vnet_buffer2 (b)->unused8)

/* The mark of an ES peer, 0 if it has none */
static_always_inline u8
es_protect_peer_mark (es_protect_main_t *em, const ip46_address_t *vtep)
{
  u32 i;
  for (i = 1; i < vec_len (em->peer_marks); i++)
    if (ip46_address_is_equal (&em->peer_marks[i], vtep))
      return i;
  return 0;
}

/* The ES peer a routed frame came from, if it has a mark */
static_always_inline const ip46_address_t *
es_protect_buffer_peer (es_protect_main_t *em, vlib_buffer_t *b)
{
  u8 mark = es_protect_buffer_mark (b);
  if (!(b->flags & ES_PROTECT_BUFFER_F_PEER) || mark == 0 ||
      mark >= vec_len (em->peer_marks))
    return 0;
  return &em->peer_marks[mark];
}

static_always_inline int
es_protect_is_isolated (const es_protect_port_t *port, const ip46_address_t *peer)
{
  const ip46_address_t *a;
  vec_foreach (a, port->isolated)
    if (ip46_address_is_equal (a, peer))
      return 1;
  return 0;
}

/* A remote VTEP that shares the port's ES: in its group or its isolation */
static_always_inline int
es_protect_is_es_peer (es_protect_main_t *em, const es_protect_port_t *port,
		       const ip46_address_t *vtep)
{
  const es_protect_nhg_t *nhg = es_protect_nhg_of (em, port->nhg_id);
  const es_protect_peer_t *peer;
  if (nhg)
    vec_foreach (peer, nhg->peers)
      if (ip46_address_is_equal (&peer->dst, vtep))
	return 1;
  return es_protect_is_isolated (port, vtep);
}

/*
 * Whether l2-fwd sent a unicast frame to sw_if_index, rather than l2-flood:
 * the L2 FIB entry of its destination points there and is not stale, by
 * l2-fwd's own sequence number check. A flood copy is BUM to EVPN.
 */
static_always_inline int
es_protect_is_known_unicast (vlib_buffer_t *b, const u8 *dmac,
			     u32 sw_if_index)
{
  clib_bihash_kv_8_8_t kv;
  l2fib_entry_result_t result;

  if (PREDICT_FALSE (!l2fib_main.mac_table_initialized))
    return 0;
  kv.key = l2fib_make_key (dmac, vnet_buffer (b)->l2.bd_index);
  if (clib_bihash_search_inline_8_8 (&l2fib_main.mac_table, &kv))
    return 0;
  result.raw = kv.value;
  if (result.fields.sw_if_index != sw_if_index)
    return 0;
  if (l2fib_entry_result_is_set_AGE_NOT (&result))
    return 1;
  return l2_fib_update_seq_num (vnet_buffer (b)->l2.l2fib_sn,
				l2_input_seq_num (sw_if_index)) ==
	 result.fields.sn;
}

/* Remove the VLAN tags of a frame that goes into a VXLAN tunnel */
static_always_inline void
es_protect_pop_tags (vlib_buffer_t *b)
{
  ethernet_header_t *e = vlib_buffer_get_current (b);
  u16 type = clib_net_to_host_u16 (e->type);
  while (type == ETHERNET_TYPE_VLAN || type == ETHERNET_TYPE_DOT1AD ||
	 type == ETHERNET_TYPE_VLAN_9100 || type == ETHERNET_TYPE_VLAN_9200)
    {
      memmove ((u8 *) e + sizeof (ethernet_vlan_header_t), e, 12);
      vlib_buffer_advance (b, sizeof (ethernet_vlan_header_t));
      e = vlib_buffer_get_current (b);
      type = clib_net_to_host_u16 (e->type);
    }
}

typedef CLIB_PACKED (struct {
  ip4_header_t ip4;
  udp_header_t udp;
  vxlan_header_t vxlan;
}) es_protect_ip4_vxlan_header_t;

typedef CLIB_PACKED (struct {
  ip6_header_t ip6;
  udp_header_t udp;
  vxlan_header_t vxlan;
}) es_protect_ip6_vxlan_header_t;

/*
 * Encapsulate an Ethernet frame for a remote VTEP, as VPP's VXLAN encap
 * does, and leave it for the underlay lookup in the default table. Returns
 * 0 if the buffer has no room for the header.
 */
static_always_inline int
es_protect_encap (vlib_main_t *vm, vlib_buffer_t *b,
		  const es_protect_peer_t *peer, u32 vni, u32 flow_hash)
{
  u32 inner_len = vlib_buffer_length_in_chain (vm, b);
  word hdr_len = peer->is_ip6 ? sizeof (es_protect_ip6_vxlan_header_t) :
				 sizeof (es_protect_ip4_vxlan_header_t);

  if (PREDICT_FALSE (b->current_data - hdr_len < -VLIB_BUFFER_PRE_DATA_SIZE))
    return 0;

  vlib_buffer_advance (b, -hdr_len);
  udp_header_t *udp;
  vxlan_header_t *vxlan;

  if (!peer->is_ip6)
    {
      es_protect_ip4_vxlan_header_t *h = vlib_buffer_get_current (b);
      clib_memset (h, 0, sizeof (*h));
      h->ip4.ip_version_and_header_length = 0x45;
      h->ip4.ttl = 254;
      h->ip4.protocol = IP_PROTOCOL_UDP;
      h->ip4.src_address = peer->src.ip4;
      h->ip4.dst_address = peer->dst.ip4;
      h->ip4.length = clib_host_to_net_u16 (inner_len + hdr_len);
      h->ip4.checksum = ip4_header_checksum (&h->ip4);
      udp = &h->udp;
      vxlan = &h->vxlan;
    }
  else
    {
      es_protect_ip6_vxlan_header_t *h = vlib_buffer_get_current (b);
      clib_memset (h, 0, sizeof (*h));
      h->ip6.ip_version_traffic_class_and_flow_label =
	clib_host_to_net_u32 (6 << 28);
      h->ip6.hop_limit = 255;
      h->ip6.protocol = IP_PROTOCOL_UDP;
      h->ip6.src_address = peer->src.ip6;
      h->ip6.dst_address = peer->dst.ip6;
      h->ip6.payload_length =
	clib_host_to_net_u16 (inner_len + hdr_len - sizeof (ip6_header_t));
      udp = &h->udp;
      vxlan = &h->vxlan;
    }

  udp->src_port = (u16) flow_hash;
  udp->dst_port = clib_host_to_net_u16 (peer->udp_port);
  udp->length = clib_host_to_net_u16 (
    inner_len + sizeof (udp_header_t) + sizeof (vxlan_header_t));
  vnet_set_vni_and_flags (vxlan, vni);

  if (peer->is_ip6)
    {
      es_protect_ip6_vxlan_header_t *h = vlib_buffer_get_current (b);
      int bogus = 0;
      udp->checksum =
	ip6_tcp_udp_icmp_compute_checksum (vm, b, &h->ip6, &bogus);
      if (udp->checksum == 0)
	udp->checksum = 0xffff;
    }

  vnet_buffer_offload_flags_clear (b, VNET_BUFFER_OFFLOAD_F_IP_CKSUM |
					VNET_BUFFER_OFFLOAD_F_UDP_CKSUM |
					VNET_BUFFER_OFFLOAD_F_TCP_CKSUM);
  b->flags &= ~(VNET_BUFFER_F_L4_CHECKSUM_COMPUTED |
		VNET_BUFFER_F_L4_CHECKSUM_CORRECT);
  vnet_buffer (b)->sw_if_index[VLIB_TX] = 0; /* the default table */
  vnet_buffer (b)->ip.flow_hash = flow_hash;
  return 1;
}

#endif /* __included_es_protect_h__ */

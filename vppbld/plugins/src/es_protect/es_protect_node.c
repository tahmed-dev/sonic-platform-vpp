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

/*
 * The L2 nodes of es_protect.
 *
 * BUM is as EVPN means it: broadcast, multicast, and unknown unicast, i.e. a
 * unicast frame that l2-flood rather than l2-fwd sent to the interface.
 *
 * es-protect-l2-out-*, on the L2 output feature arcs of an interface of a
 * bridge domain. They run before the L2 output's own drop of a port that is
 * down, so a protected port that has failed still sees the frames for it:
 * - tx drop (single-active);
 * - tunnel-terminated BUM: dropped by a non-DF port or VLAN member, or by a
 *   port isolated from the remote VTEP the frame came from (split horizon);
 * - protection path: BUM the flood list also carries to the ES peers is
 *   dropped: broadcast and multicast, and unknown unicast from a local port
 *   or the BVI of a bridge domain with an L2 VNI. A frame from an ES peer is
 *   dropped too, so that an L2 frame cannot loop between peers whose ports
 *   are both down; a routed frame has lost its tunnel to routing and is
 *   redirected, its TTL bounds such a loop. The rest goes to an ES peer,
 *   chosen by flow hash: a bridged frame in the bridge domain's L2 VNI, a
 *   routed one (from the bridge domain's BVI) in its L3 VNI with the peer's
 *   router MAC as destination.
 * es-protect-l2-in-*, on the L2 input arcs: rx drop (single-active).
 * es-protect-group-output, the output of a remote VTEP group interface:
 *   known unicast goes to a member, BUM is dropped (the flood list carries
 *   it to every remote VTEP).
 */

#include <vnet/feature/feature.h>
#include <vnet/l2/l2_in_out_feat_arc.h>
#include <vnet/l2/l2_bd.h>
#include <es_protect/es_protect.h>

#define foreach_es_protect_error                                              \
  _ (PROTECTED, "redirected to an ES peer")                                   \
  _ (TX_DROP, "tx drop")                                                      \
  _ (RX_DROP, "rx drop")                                                      \
  _ (NON_DF, "tunnel-terminated BUM, not the DF")                             \
  _ (SPLIT_HORIZON, "tunnel-terminated BUM from an ES peer")                  \
  _ (PROTECTION_BUM, "BUM on the protection path")                            \
  _ (PROTECTION_FROM_PEER, "from an ES peer, on the protection path")         \
  _ (NO_PEER, "no ES peer")                                                   \
  _ (NO_VNI, "no VNI for the bridge domain")                                  \
  _ (NO_HEADROOM, "no room for the VXLAN header")                             \
  _ (GROUP_SENT, "sent to a remote VTEP group member")                        \
  _ (GROUP_BUM, "BUM on a remote VTEP group")

typedef enum
{
#define _(sym, str) ES_PROTECT_ERROR_##sym,
  foreach_es_protect_error
#undef _
    ES_PROTECT_N_ERROR,
} es_protect_error_t;

static char *es_protect_error_strings[] = {
#define _(sym, string) string,
  foreach_es_protect_error
#undef _
};

typedef enum
{
  ES_PROTECT_NEXT_DROP,
  ES_PROTECT_NEXT_IP4_LOOKUP,
  ES_PROTECT_NEXT_IP6_LOOKUP,
  ES_PROTECT_N_NEXT,
} es_protect_next_t;

typedef struct
{
  u32 sw_if_index;
  u32 error;
  u32 vni;
  ip46_address_t peer;
  u8 path;
  u8 routed;
} es_protect_trace_t;

static u8 *
format_es_protect_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  es_protect_trace_t *t = va_arg (*args, es_protect_trace_t *);

  s = format (s, "es-protect: sw_if_index %d path %U", t->sw_if_index,
	      format_es_protect_path, (u32) t->path);
  if (t->error < ES_PROTECT_N_ERROR)
    s = format (s, " %s", es_protect_error_strings[t->error]);
  if (t->vni)
    s = format (s, " vni %d peer %U%s", t->vni, format_ip46_address, &t->peer,
		IP46_TYPE_ANY, t->routed ? " routed" : "");
  return s;
}

static_always_inline u32
es_protect_bd_id (u32 bd_index)
{
  l2_bridge_domain_t *bd =
    l2input_bd_config_from_index (&l2input_main, bd_index);
  return bd ? bd->bd_id : ~0;
}

static_always_inline int
es_protect_is_routed (vlib_buffer_t *b)
{
  l2_bridge_domain_t *bd =
    l2input_bd_config_from_index (&l2input_main, vnet_buffer (b)->l2.bd_index);
  return bd && bd->bvi_sw_if_index != ~0 &&
	 vnet_buffer (b)->sw_if_index[VLIB_RX] == bd->bvi_sw_if_index;
}

/* Whether a frame at the L2 output of sw_if_index is BUM; *bum caches it,
 * -1 until a lookup is needed */
static_always_inline int
es_protect_is_bum (vlib_buffer_t *b, u32 sw_if_index, i8 *bum)
{
  if (*bum < 0)
    {
      const ethernet_header_t *e = vlib_buffer_get_current (b);
      *bum = ethernet_address_cast (e->dst_address) ||
	     !es_protect_is_known_unicast (b, e->dst_address, sw_if_index);
    }
  return *bum;
}

/*
 * Send a unicast frame to an ES peer of the group. Returns the error,
 * ES_PROTECT_N_ERROR on success, and sets next and the trace fields.
 */
static_always_inline u32
es_protect_to_peer (vlib_main_t *vm, es_protect_main_t *em, vlib_buffer_t *b,
		    u32 nhg_id, const es_protect_bd_t *bd, int routed,
		    u16 *next, es_protect_trace_t *t)
{
  const es_protect_nhg_t *nhg = es_protect_nhg_of (em, nhg_id);
  u32 vni = 0;

  if (!nhg || vec_len (nhg->peers) == 0)
    return ES_PROTECT_ERROR_NO_PEER;

  es_protect_pop_tags (b);
  u32 flow_hash = vnet_l2_compute_flow_hash (b);
  const es_protect_peer_t *peer =
    &nhg->peers[flow_hash % vec_len (nhg->peers)];

  /* routed in the L3 VNI if there is one and the peer's router MAC is known,
   * else bridged in the L2 VNI */
  if (routed && bd && bd->l3_vni && !mac_address_is_zero (&peer->rmac))
    vni = bd->l3_vni;
  else if (bd && bd->l2_vni)
    {
      vni = bd->l2_vni;
      routed = 0;
    }
  else
    return ES_PROTECT_ERROR_NO_VNI;

  if (routed)
    {
      ethernet_header_t *e = vlib_buffer_get_current (b);
      mac_address_to_bytes (&peer->rmac, e->dst_address);
      mac_address_to_bytes (&bd->local_rmac, e->src_address);
    }

  if (!es_protect_encap (vm, b, peer, vni, flow_hash))
    return ES_PROTECT_ERROR_NO_HEADROOM;

  *next =
    peer->is_ip6 ? ES_PROTECT_NEXT_IP6_LOOKUP : ES_PROTECT_NEXT_IP4_LOOKUP;
  t->vni = vni;
  t->peer = peer->dst;
  t->routed = routed;
  return ES_PROTECT_N_ERROR;
}

/* A frame for a port on the protection path; see the top of the file */
static_always_inline u32
es_protect_protection (vlib_main_t *vm, es_protect_main_t *em,
		       vlib_buffer_t *b, const es_protect_port_t *port,
		       u32 sw_if_index, i8 *bum, u16 *next,
		       es_protect_trace_t *t)
{
  const ethernet_header_t *e = vlib_buffer_get_current (b);
  if (ethernet_address_cast (e->dst_address))
    return ES_PROTECT_ERROR_PROTECTION_BUM;

  vxlan_tunnel_t *tunnel = es_protect_rx_tunnel (em, b);
  if (tunnel && es_protect_is_es_peer (em, port, &tunnel->dst))
    return ES_PROTECT_ERROR_PROTECTION_FROM_PEER;

  /* l2-flood keeps a frame from a tunnel (split horizon group 1) off the
   * other tunnels, but not one from a local port or the BVI */
  const es_protect_bd_t *bd =
    es_protect_bd_of (em, es_protect_bd_id (vnet_buffer (b)->l2.bd_index));
  if (vnet_buffer (b)->l2.shg == 0 && bd && bd->l2_vni &&
      es_protect_is_bum (b, sw_if_index, bum))
    return ES_PROTECT_ERROR_PROTECTION_BUM;

  return es_protect_to_peer (vm, em, b, port->nhg_id, bd,
			     es_protect_is_routed (b), next, t);
}

static_always_inline uword
es_protect_l2_out_inline (vlib_main_t *vm, vlib_node_runtime_t *node,
			  vlib_frame_t *frame)
{
  es_protect_main_t *em = &es_protect_main;
  u32 n_left = frame->n_vectors, *from = vlib_frame_vector_args (frame);
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 n_protected = 0;

  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left > 0)
    {
      es_protect_trace_t t = { .error = ES_PROTECT_N_ERROR };
      u32 sw_if_index = vnet_buffer (b[0])->sw_if_index[VLIB_TX];
      es_protect_port_t *port = es_protect_port_of (em, sw_if_index);
      es_protect_vlan_member_t *vlan_member =
	es_protect_vlan_member_of (em, sw_if_index);
      vxlan_tunnel_t *tunnel = 0;
      i8 bum = -1;
      u32 error = ES_PROTECT_N_ERROR;

      vnet_feature_next_u16 (next, b[0]);
      t.sw_if_index = sw_if_index;
      t.path = port ? port->path : ES_PROTECT_PATH_NA;

      if ((port && port->tx_drop) || (vlan_member && vlan_member->tx_drop))
	error = ES_PROTECT_ERROR_TX_DROP;
      else if (((port && (port->tt_bum_tx_drop || vec_len (port->isolated))) ||
		(vlan_member && vlan_member->tt_bum_tx_drop)) &&
	       (tunnel = es_protect_rx_tunnel (em, b[0])) &&
	       es_protect_is_bum (b[0], sw_if_index, &bum))
	{
	  if ((port && port->tt_bum_tx_drop) ||
	      (vlan_member && vlan_member->tt_bum_tx_drop))
	    error = ES_PROTECT_ERROR_NON_DF;
	  else if (port && es_protect_is_isolated (port, &tunnel->dst))
	    error = ES_PROTECT_ERROR_SPLIT_HORIZON;
	}

      if (error == ES_PROTECT_N_ERROR && port &&
	  port->path == ES_PROTECT_PATH_PROTECTION)
	{
	  error = es_protect_protection (vm, em, b[0], port, sw_if_index, &bum,
					 next, &t);
	  if (error == ES_PROTECT_N_ERROR)
	    {
	      n_protected++;
	      t.error = ES_PROTECT_ERROR_PROTECTED;
	    }
	}

      if (error != ES_PROTECT_N_ERROR)
	{
	  next[0] = ES_PROTECT_NEXT_DROP;
	  b[0]->error = node->errors[error];
	  t.error = error;
	}

      if (PREDICT_FALSE (b[0]->flags & VLIB_BUFFER_IS_TRACED))
	{
	  es_protect_trace_t *tr = vlib_add_trace (vm, node, b[0], sizeof (t));
	  *tr = t;
	}

      b++;
      next++;
      n_left--;
    }

  vlib_node_increment_counter (vm, node->node_index,
			       ES_PROTECT_ERROR_PROTECTED, n_protected);
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

static_always_inline uword
es_protect_l2_in_inline (vlib_main_t *vm, vlib_node_runtime_t *node,
			 vlib_frame_t *frame)
{
  es_protect_main_t *em = &es_protect_main;
  u32 n_left = frame->n_vectors, *from = vlib_frame_vector_args (frame);
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;

  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left > 0)
    {
      u32 sw_if_index = vnet_buffer (b[0])->sw_if_index[VLIB_RX];
      es_protect_port_t *port = es_protect_port_of (em, sw_if_index);
      es_protect_vlan_member_t *vlan_member =
	es_protect_vlan_member_of (em, sw_if_index);

      vnet_feature_next_u16 (next, b[0]);
      if ((port && port->rx_drop) || (vlan_member && vlan_member->rx_drop))
	{
	  next[0] = ES_PROTECT_NEXT_DROP;
	  b[0]->error = node->errors[ES_PROTECT_ERROR_RX_DROP];
	}
      if (PREDICT_FALSE (b[0]->flags & VLIB_BUFFER_IS_TRACED))
	{
	  es_protect_trace_t *tr =
	    vlib_add_trace (vm, node, b[0], sizeof (*tr));
	  clib_memset (tr, 0, sizeof (*tr));
	  tr->sw_if_index = sw_if_index;
	  tr->path = port ? port->path : ES_PROTECT_PATH_NA;
	  tr->error = next[0] == ES_PROTECT_NEXT_DROP ?
			ES_PROTECT_ERROR_RX_DROP :
			ES_PROTECT_N_ERROR;
	}
      b++;
      next++;
      n_left--;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

#define _(arc, sym)                                                           \
  VLIB_NODE_FN (es_protect_l2_out_##sym##_node)                               \
  (vlib_main_t * vm, vlib_node_runtime_t * node, vlib_frame_t * frame)       \
  {                                                                           \
    return es_protect_l2_out_inline (vm, node, frame);                        \
  }                                                                           \
  VLIB_REGISTER_NODE (es_protect_l2_out_##sym##_node) = {                     \
    .name = "es-protect-l2-out-" #sym,                                        \
    .vector_size = sizeof (u32),                                              \
    .format_trace = format_es_protect_trace,                                  \
    .type = VLIB_NODE_TYPE_INTERNAL,                                          \
    .n_errors = ES_PROTECT_N_ERROR,                                           \
    .error_strings = es_protect_error_strings,                                \
    .n_next_nodes = ES_PROTECT_N_NEXT,                                        \
    .next_nodes = {                                                           \
      [ES_PROTECT_NEXT_DROP] = "error-drop",                                  \
      [ES_PROTECT_NEXT_IP4_LOOKUP] = "ip4-lookup",                            \
      [ES_PROTECT_NEXT_IP6_LOOKUP] = "ip6-lookup",                            \
    },                                                                        \
  };                                                                          \
  VNET_FEATURE_INIT (es_protect_l2_out_##sym##_feat, static) = {              \
    .arc_name = "l2-output-" #arc,                                            \
    .node_name = "es-protect-l2-out-" #sym,                                   \
    .runs_before = VNET_FEATURES ("l2-output-feat-arc-end"),                  \
  };                                                                          \
  VLIB_NODE_FN (es_protect_l2_in_##sym##_node)                                \
  (vlib_main_t * vm, vlib_node_runtime_t * node, vlib_frame_t * frame)       \
  {                                                                           \
    return es_protect_l2_in_inline (vm, node, frame);                         \
  }                                                                           \
  VLIB_REGISTER_NODE (es_protect_l2_in_##sym##_node) = {                      \
    .name = "es-protect-l2-in-" #sym,                                         \
    .vector_size = sizeof (u32),                                              \
    .format_trace = format_es_protect_trace,                                  \
    .type = VLIB_NODE_TYPE_INTERNAL,                                          \
    .n_errors = ES_PROTECT_N_ERROR,                                           \
    .error_strings = es_protect_error_strings,                                \
    .n_next_nodes = ES_PROTECT_N_NEXT,                                        \
    .next_nodes = {                                                           \
      [ES_PROTECT_NEXT_DROP] = "error-drop",                                  \
      [ES_PROTECT_NEXT_IP4_LOOKUP] = "ip4-lookup",                            \
      [ES_PROTECT_NEXT_IP6_LOOKUP] = "ip6-lookup",                            \
    },                                                                        \
  };                                                                          \
  VNET_FEATURE_INIT (es_protect_l2_in_##sym##_feat, static) = {               \
    .arc_name = "l2-input-" #arc,                                             \
    .node_name = "es-protect-l2-in-" #sym,                                    \
    .runs_before = VNET_FEATURES ("l2-input-feat-arc-end"),                   \
  };

_ (ip4, ip4)
_ (ip6, ip6)
_ (nonip, nonip)
#undef _

VLIB_NODE_FN (es_protect_group_output_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  es_protect_main_t *em = &es_protect_main;
  vnet_main_t *vnm = em->vnet_main;
  u32 n_left = frame->n_vectors, *from = vlib_frame_vector_args (frame);
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 n_sent = 0;

  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left > 0)
    {
      es_protect_trace_t t = { .error = ES_PROTECT_N_ERROR,
			       .path = ES_PROTECT_PATH_NA };
      u32 sw_if_index = vnet_buffer (b[0])->sw_if_index[VLIB_TX];
      vnet_hw_interface_t *hi = vnet_get_sup_hw_interface (vnm, sw_if_index);
      es_protect_group_if_t *gi = pool_elt_at_index (em->group_ifs,
						     hi->dev_instance);
      i8 bum = -1;
      u32 error;

      t.sw_if_index = sw_if_index;
      if (es_protect_is_bum (b[0], sw_if_index, &bum))
	error = ES_PROTECT_ERROR_GROUP_BUM;
      else
	error = es_protect_to_peer (vm, em, b[0], gi->nhg_id,
				    es_protect_bd_of (em, gi->bd_id), 0, next,
				    &t);

      if (error != ES_PROTECT_N_ERROR)
	{
	  next[0] = ES_PROTECT_NEXT_DROP;
	  b[0]->error = node->errors[error];
	  t.error = error;
	}
      else
	{
	  n_sent++;
	  t.error = ES_PROTECT_ERROR_GROUP_SENT;
	}

      if (PREDICT_FALSE (b[0]->flags & VLIB_BUFFER_IS_TRACED))
	{
	  es_protect_trace_t *tr = vlib_add_trace (vm, node, b[0], sizeof (t));
	  *tr = t;
	}

      b++;
      next++;
      n_left--;
    }

  vlib_node_increment_counter (vm, node->node_index,
			       ES_PROTECT_ERROR_GROUP_SENT, n_sent);
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (es_protect_group_output_node) = {
  .name = "es-protect-group-output",
  .vector_size = sizeof (u32),
  .format_trace = format_es_protect_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ES_PROTECT_N_ERROR,
  .error_strings = es_protect_error_strings,
  .n_next_nodes = ES_PROTECT_N_NEXT,
  .next_nodes = {
    [ES_PROTECT_NEXT_DROP] = "error-drop",
    [ES_PROTECT_NEXT_IP4_LOOKUP] = "ip4-lookup",
    [ES_PROTECT_NEXT_IP6_LOOKUP] = "ip6-lookup",
  },
};

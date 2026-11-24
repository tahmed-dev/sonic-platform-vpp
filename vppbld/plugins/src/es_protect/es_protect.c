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
 * es_protect: EVPN multihoming data plane for the SAI EVPN-MH model.
 *
 * Bridge port protection follows the SAI bridge port attributes:
 * - admin PRIMARY / PROTECTION pins the path;
 * - in software mode, AUTO is the primary path: the control plane switches
 *   by setting the admin mode (or the deprecated SET_SWITCHOVER, which maps
 *   true to PROTECTION and false to AUTO);
 * - in hardware mode, AUTO follows the port: its failure (link or admin
 *   down) moves the traffic to the protection group at once, and its
 *   recovery moves it back, after the wait to restore time, if revertive.
 *   Only these transitions raise an event; an admin change reports its
 *   outcome in the API reply.
 */

#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/l2/l2_in_out_feat_arc.h>
#include <vnet/l2/l2_bd.h>
#include <es_protect/es_protect.h>

es_protect_main_t es_protect_main;

enum
{
  ES_PROTECT_WTR_EVENT_UPDATE = 1,
};

u8 *
format_es_protect_path (u8 *s, va_list *args)
{
  u32 path = va_arg (*args, u32);
  switch (path)
    {
    case ES_PROTECT_PATH_PRIMARY:
      return format (s, "primary");
    case ES_PROTECT_PATH_PROTECTION:
      return format (s, "protection");
    default:
      return format (s, "not-applicable");
    }
}

/* The vxlan plugin may load after this one: resolve it on first use */
void
es_protect_resolve_vxlan (void)
{
  es_protect_main_t *em = &es_protect_main;
  vnet_device_class_t *dc;

  if (em->vxm)
    return;
  vec_foreach (dc, em->vnet_main->interface_main.device_classes)
    if (dc->name && !strcmp (dc->name, "VXLAN"))
      {
	em->vxlan_dev_class_index = dc->index;
	break;
      }
  if (em->vxlan_dev_class_index == ~0)
    return;
  em->vxm = vlib_get_plugin_symbol ("vxlan_plugin.so", "vxlan_main");
}

static es_protect_port_t *
es_protect_port_get (u32 sw_if_index, int create)
{
  es_protect_main_t *em = &es_protect_main;

  if (sw_if_index < vec_len (em->ports) && em->ports[sw_if_index].in_use)
    return &em->ports[sw_if_index];
  if (!create)
    return 0;
  vec_validate (em->ports, sw_if_index);
  es_protect_port_t *port = &em->ports[sw_if_index];
  clib_memset (port, 0, sizeof (*port));
  port->in_use = 1;
  port->nhg_id = ~0;
  port->path = ES_PROTECT_PATH_NA;
  port->revertive = 1;
  return port;
}

/*
 * Whether the port can forward. link_up is the new link state when called
 * from a link event, which runs before VPP records it, else -1.
 */
static int
es_protect_primary_up (u32 sw_if_index, int link_up)
{
  vnet_main_t *vnm = es_protect_main.vnet_main;
  vnet_sw_interface_t *si = vnet_get_sw_interface_or_null (vnm, sw_if_index);
  if (!si)
    return 0;
  if (link_up < 0)
    link_up = vnet_sw_interface_is_link_up (vnm, sw_if_index);
  return vnet_sw_interface_is_admin_up (vnm, sw_if_index) && link_up;
}

static void
es_protect_wtr_kick (void)
{
  es_protect_main_t *em = &es_protect_main;
  vlib_process_signal_event (em->vlib_main, em->wtr_process_node_index,
			     ES_PROTECT_WTR_EVENT_UPDATE, 0);
}

/* Commit a port's path; the BVIs mark routed frames only while one protects */
static void
es_protect_port_path_set (es_protect_port_t *port, u8 path)
{
  es_protect_main_t *em = &es_protect_main;

  if (port->path == ES_PROTECT_PATH_PROTECTION)
    em->n_on_protection--;
  if (path == ES_PROTECT_PATH_PROTECTION)
    em->n_on_protection++;
  port->path = path;
}

/*
 * Choose the committed path of a port from its configuration and the state
 * of the port. hw_event is set when the call comes from a port event or the
 * wait to restore timer rather than from configuration: only then does a
 * change raise an event. link_up as for es_protect_primary_up().
 */
static void
es_protect_port_eval (u32 sw_if_index, int hw_event, int link_up)
{
  es_protect_main_t *em = &es_protect_main;
  es_protect_port_t *port = es_protect_port_get (sw_if_index, 0);
  vlib_main_t *vm = em->vlib_main;
  u8 path, reason = ES_PROTECT_EV_PRIMARY_FAILURE;

  if (!port)
    return;

  if (port->nhg_id == ~0)
    {
      es_protect_port_path_set (port, ES_PROTECT_PATH_NA);
      port->wtr_deadline = 0;
      return;
    }

  path = port->path == ES_PROTECT_PATH_NA ? ES_PROTECT_PATH_PRIMARY :
					    port->path;

  if (port->admin == ES_PROTECT_ADMIN_PRIMARY_)
    {
      path = ES_PROTECT_PATH_PRIMARY;
      port->wtr_deadline = 0;
    }
  else if (port->admin == ES_PROTECT_ADMIN_PROTECTION_)
    {
      path = ES_PROTECT_PATH_PROTECTION;
      port->wtr_deadline = 0;
    }
  else if (port->mode == ES_PROTECT_MODE_SW)
    {
      path = ES_PROTECT_PATH_PRIMARY;
      port->wtr_deadline = 0;
    }
  else if (!es_protect_primary_up (sw_if_index, link_up))
    {
      path = ES_PROTECT_PATH_PROTECTION;
      port->wtr_deadline = 0;
      reason = ES_PROTECT_EV_PRIMARY_FAILURE;
    }
  else if (path == ES_PROTECT_PATH_PROTECTION && port->revertive)
    {
      f64 now = vlib_time_now (vm);
      if (port->wtr_ms == 0 ||
	  (port->wtr_deadline != 0 && now >= port->wtr_deadline))
	{
	  path = ES_PROTECT_PATH_PRIMARY;
	  port->wtr_deadline = 0;
	  reason = ES_PROTECT_EV_PRIMARY_RECOVERY;
	}
      else if (port->wtr_deadline == 0)
	{
	  port->wtr_deadline = now + port->wtr_ms / 1000.0;
	  es_protect_wtr_kick ();
	}
    }
  else
    port->wtr_deadline = 0;

  if (path != port->path)
    {
      u8 previous = port->path;
      es_protect_port_path_set (port, path);
      if (hw_event && previous != ES_PROTECT_PATH_NA)
	es_protect_send_event (sw_if_index, previous, path, reason);
    }
}

/*
 * Give every ES peer, of a protection group or an isolation list, a mark
 * for the routed frames that come from it, and take it from VTEPs that are
 * peers no more. A peer keeps its mark, so a frame on its way keeps its
 * meaning. 255 marks at most: a peer beyond them has none.
 */
static void
es_protect_peer_marks_update (void)
{
  es_protect_main_t *em = &es_protect_main;
  ip46_address_t *peers = 0, *a, *m;
  es_protect_nhg_t *nhg;
  es_protect_peer_t *peer;
  es_protect_port_t *port;

  pool_foreach (nhg, em->nhgs)
    vec_foreach (peer, nhg->peers)
      vec_add1 (peers, peer->dst);
  vec_foreach (port, em->ports)
    if (port->in_use)
      vec_append (peers, port->isolated);

  for (m = em->peer_marks + 1; m < vec_end (em->peer_marks); m++)
    {
      vec_foreach (a, peers)
	if (ip46_address_is_equal (a, m))
	  break;
      if (a == vec_end (peers))
	ip46_address_reset (m);
    }
  vec_foreach (a, peers)
    {
      if (es_protect_peer_mark (em, a))
	continue;
      for (m = em->peer_marks + 1; m < vec_end (em->peer_marks); m++)
	if (ip46_address_is_zero (m))
	  break;
      if (m < vec_end (em->peer_marks))
	*m = *a;
      else if (vec_len (em->peer_marks) <= 255)
	vec_add1 (em->peer_marks, *a);
    }
  vec_free (peers);
}

int
es_protect_nhg_set (u32 nhg_id, es_protect_peer_t *peers)
{
  es_protect_main_t *em = &es_protect_main;
  es_protect_nhg_t *nhg;
  uword *p = hash_get (em->nhg_by_id, nhg_id);

  if (nhg_id == ~0)
    return VNET_API_ERROR_INVALID_VALUE;
  if (p)
    nhg = pool_elt_at_index (em->nhgs, p[0]);
  else
    {
      pool_get_zero (em->nhgs, nhg);
      nhg->nhg_id = nhg_id;
      hash_set (em->nhg_by_id, nhg_id, nhg - em->nhgs);
    }
  vec_free (nhg->peers);
  nhg->peers = vec_dup (peers);
  es_protect_peer_marks_update ();
  return 0;
}

int
es_protect_nhg_del (u32 nhg_id)
{
  es_protect_main_t *em = &es_protect_main;
  uword *p = hash_get (em->nhg_by_id, nhg_id);
  es_protect_group_if_t *gi;
  es_protect_port_t *port;

  if (!p)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  vec_foreach (port, em->ports)
    if (port->in_use && port->nhg_id == nhg_id)
      return VNET_API_ERROR_INSTANCE_IN_USE;
  pool_foreach (gi, em->group_ifs)
    if (gi->nhg_id == nhg_id)
      return VNET_API_ERROR_INSTANCE_IN_USE;

  es_protect_nhg_t *nhg = pool_elt_at_index (em->nhgs, p[0]);
  vec_free (nhg->peers);
  hash_unset (em->nhg_by_id, nhg_id);
  pool_put (em->nhgs, nhg);
  es_protect_peer_marks_update ();
  return 0;
}

int
es_protect_bd_set (u32 bd_id, int is_add, u32 l2_vni, u32 l3_vni,
		   const mac_address_t *local_rmac)
{
  es_protect_main_t *em = &es_protect_main;
  uword *p = hash_get (em->bd_by_id, bd_id);
  es_protect_bd_t *bd;

  if (!is_add)
    {
      if (!p)
	return VNET_API_ERROR_NO_SUCH_ENTRY;
      /* p points into the hash, which the unset clears */
      u32 index = p[0];
      hash_unset (em->bd_by_id, bd_id);
      pool_put_index (em->bds, index);
      return 0;
    }
  if (p)
    bd = pool_elt_at_index (em->bds, p[0]);
  else
    {
      pool_get_zero (em->bds, bd);
      hash_set (em->bd_by_id, bd_id, bd - em->bds);
    }
  bd->bd_id = bd_id;
  bd->l2_vni = l2_vni;
  bd->l3_vni = l3_vni;
  mac_address_copy (&bd->local_rmac, local_rmac);
  return 0;
}

int
es_protect_port_protection_set (u32 sw_if_index, u32 nhg_id, u8 mode,
				u8 admin, u8 revertive, u32 wtr_ms, u8 *pathp)
{
  es_protect_main_t *em = &es_protect_main;
  vnet_main_t *vnm = em->vnet_main;

  if (!vnet_sw_interface_is_api_valid (vnm, sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
  if (mode > ES_PROTECT_MODE_HW || admin > ES_PROTECT_ADMIN_PROTECTION_)
    return VNET_API_ERROR_INVALID_VALUE;
  if (nhg_id != ~0 && !hash_get (em->nhg_by_id, nhg_id))
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  /* SAI: forcing PROTECTION with no protection group is invalid */
  if (nhg_id == ~0 && admin == ES_PROTECT_ADMIN_PROTECTION_)
    return VNET_API_ERROR_INVALID_VALUE;

  es_protect_port_t *port = es_protect_port_get (sw_if_index, 1);
  if (port->nhg_id != nhg_id)
    port->wtr_deadline = 0;
  port->nhg_id = nhg_id;
  port->mode = mode;
  port->admin = admin;
  port->revertive = revertive;
  if (port->wtr_ms != wtr_ms)
    port->wtr_deadline = 0;
  port->wtr_ms = wtr_ms;

  es_protect_port_eval (sw_if_index, 0, -1);
  if (pathp)
    *pathp = port->path;
  return 0;
}

int
es_protect_port_state_get (u32 sw_if_index, u8 *pathp, u8 *primary_upp)
{
  es_protect_main_t *em = &es_protect_main;

  if (!vnet_sw_interface_is_api_valid (em->vnet_main, sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
  es_protect_port_t *port = es_protect_port_get (sw_if_index, 0);
  *pathp = port ? port->path : ES_PROTECT_PATH_NA;
  *primary_upp = es_protect_primary_up (sw_if_index, -1);
  return 0;
}

int
es_protect_port_drop_set (u32 sw_if_index, int is_vlan_member,
			  u8 tt_bum_tx_drop, u8 rx_drop, u8 tx_drop)
{
  es_protect_main_t *em = &es_protect_main;

  if (!vnet_sw_interface_is_api_valid (em->vnet_main, sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
  if (is_vlan_member)
    {
      vec_validate (em->vlan_members, sw_if_index);
      es_protect_vlan_member_t *vlan_member = &em->vlan_members[sw_if_index];
      vlan_member->tt_bum_tx_drop = tt_bum_tx_drop;
      vlan_member->rx_drop = rx_drop;
      vlan_member->tx_drop = tx_drop;
      return 0;
    }
  es_protect_port_t *port = es_protect_port_get (sw_if_index, 1);
  port->tt_bum_tx_drop = tt_bum_tx_drop;
  port->rx_drop = rx_drop;
  port->tx_drop = tx_drop;
  return 0;
}

int
es_protect_port_isolation_set (u32 sw_if_index, ip46_address_t *peers)
{
  es_protect_main_t *em = &es_protect_main;

  if (!vnet_sw_interface_is_api_valid (em->vnet_main, sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
  es_protect_port_t *port = es_protect_port_get (sw_if_index, 1);
  vec_free (port->isolated);
  port->isolated = vec_dup (peers);
  es_protect_peer_marks_update ();
  es_protect_resolve_vxlan ();
  return 0;
}

static const char *es_protect_out_arcs[][2] = {
  { "l2-output-ip4", "es-protect-l2-out-ip4" },
  { "l2-output-ip6", "es-protect-l2-out-ip6" },
  { "l2-output-nonip", "es-protect-l2-out-nonip" },
};

static const char *es_protect_in_arcs[][2] = {
  { "l2-input-ip4", "es-protect-l2-in-ip4" },
  { "l2-input-ip6", "es-protect-l2-in-ip6" },
  { "l2-input-nonip", "es-protect-l2-in-nonip" },
};

/*
 * An interface of a bridge domain: the port itself, or a sub-interface of it
 * for a tagged VLAN member. Both take the port's controls.
 */
int
es_protect_intf_enable_disable (u32 sw_if_index, int enable)
{
  es_protect_main_t *em = &es_protect_main;
  vnet_main_t *vnm = em->vnet_main;
  int i, rv;

  if (!vnet_sw_interface_is_api_valid (vnm, sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;

  vec_validate_init_empty (em->port_of, sw_if_index, ~0);
  if (enable && em->port_of[sw_if_index] != ~0)
    {
      /*
       * Enabled already. An interface that leaves its bridge domain loses
       * its L2 feature bits, so set them again rather than adding the
       * features twice.
       */
      l2output_intf_bitmap_enable (sw_if_index, L2OUTPUT_FEAT_OUTPUT_FEAT_ARC,
				   1);
      l2input_intf_bitmap_enable (sw_if_index, L2INPUT_FEAT_INPUT_FEAT_ARC, 1);
      return 0;
    }
  if (!enable && em->port_of[sw_if_index] == ~0)
    return 0;
  if (enable)
    em->port_of[sw_if_index] =
      vnet_get_sup_sw_interface (vnm, sw_if_index)->sw_if_index;
  else
    em->port_of[sw_if_index] = ~0;

  for (i = 0; i < ARRAY_LEN (es_protect_out_arcs); i++)
    {
      rv = vnet_l2_feature_enable_disable (es_protect_out_arcs[i][0],
					   es_protect_out_arcs[i][1],
					   sw_if_index, enable, 0, 0);
      if (rv)
	return rv;
      rv = vnet_l2_feature_enable_disable (es_protect_in_arcs[i][0],
					   es_protect_in_arcs[i][1],
					   sw_if_index, enable, 0, 0);
      if (rv)
	return rv;
    }
  es_protect_resolve_vxlan ();
  return 0;
}

static clib_error_t *
es_protect_group_admin_up_down (vnet_main_t *vnm, u32 hw_if_index, u32 flags)
{
  u32 hw_flags = (flags & VNET_SW_INTERFACE_FLAG_ADMIN_UP) ?
		   VNET_HW_INTERFACE_FLAG_LINK_UP :
		   0;
  vnet_hw_interface_set_flags (vnm, hw_if_index, hw_flags);
  return 0;
}

static u8 *
format_es_protect_group_name (u8 *s, va_list *args)
{
  u32 dev_instance = va_arg (*args, u32);
  return format (s, "es_protect_group%d", dev_instance);
}

VNET_DEVICE_CLASS (es_protect_group_device_class) = {
  .name = "es-protect-group",
  .format_device_name = format_es_protect_group_name,
  .admin_up_down_function = es_protect_group_admin_up_down,
};

int
es_protect_group_if_create (u32 nhg_id, u32 bd_id, u32 *sw_if_indexp)
{
  es_protect_main_t *em = &es_protect_main;
  vnet_main_t *vnm = em->vnet_main;
  es_protect_group_if_t *gi;
  u8 address[6] = { 0x02, 0xfe, 0, 0, 0, 0 };

  if (!hash_get (em->nhg_by_id, nhg_id))
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  pool_foreach (gi, em->group_ifs)
    if (gi->nhg_id == nhg_id && gi->bd_id == bd_id)
      {
	*sw_if_indexp = gi->sw_if_index;
	return 0;
      }

  pool_get_zero (em->group_ifs, gi);
  u32 dev_instance = gi - em->group_ifs;
  address[4] = dev_instance >> 8;
  address[5] = dev_instance;

  vnet_eth_interface_registration_t eir = {};
  eir.dev_class_index = es_protect_group_device_class.index;
  eir.dev_instance = dev_instance;
  eir.address = address;
  gi->hw_if_index = vnet_eth_register_interface (vnm, &eir);
  vnet_hw_interface_t *hi = vnet_get_hw_interface (vnm, gi->hw_if_index);
  gi->sw_if_index = hi->sw_if_index;
  gi->nhg_id = nhg_id;
  gi->bd_id = bd_id;
  vnet_set_interface_output_node (vnm, gi->hw_if_index,
				  es_protect_group_output_node.index);
  vnet_sw_interface_set_flags (vnm, gi->sw_if_index,
			       VNET_SW_INTERFACE_FLAG_ADMIN_UP);
  *sw_if_indexp = gi->sw_if_index;
  return 0;
}

int
es_protect_group_if_delete (u32 sw_if_index)
{
  es_protect_main_t *em = &es_protect_main;
  vnet_main_t *vnm = em->vnet_main;
  es_protect_group_if_t *gi;

  pool_foreach (gi, em->group_ifs)
    if (gi->sw_if_index == sw_if_index)
      {
	vnet_sw_interface_set_flags (vnm, sw_if_index, 0);
	ethernet_delete_interface (vnm, gi->hw_if_index);
	pool_put (em->group_ifs, gi);
	return 0;
      }
  return VNET_API_ERROR_INVALID_SW_IF_INDEX;
}

int
es_protect_want_events (u32 client_index, u32 pid, int enable)
{
  es_protect_main_t *em = &es_protect_main;
  es_protect_event_reg_t *reg;

  pool_foreach (reg, em->event_regs)
    if (reg->client_index == client_index)
      {
	if (!enable)
	  pool_put (em->event_regs, reg);
	return 0;
      }
  if (!enable)
    return VNET_API_ERROR_INVALID_REGISTRATION;
  pool_get_zero (em->event_regs, reg);
  reg->client_index = client_index;
  reg->client_pid = pid;
  return 0;
}

static clib_error_t *
es_protect_sw_admin_up_down (vnet_main_t *vnm, u32 sw_if_index, u32 flags)
{
  if (es_protect_port_get (sw_if_index, 0))
    es_protect_port_eval (sw_if_index, 1, -1);
  return 0;
}

VNET_SW_INTERFACE_ADMIN_UP_DOWN_FUNCTION (es_protect_sw_admin_up_down);

static clib_error_t *
es_protect_hw_link_up_down (vnet_main_t *vnm, u32 hw_if_index, u32 flags)
{
  vnet_hw_interface_t *hi = vnet_get_hw_interface (vnm, hw_if_index);
  if (es_protect_port_get (hi->sw_if_index, 0))
    es_protect_port_eval (hi->sw_if_index, 1,
			  (flags & VNET_HW_INTERFACE_FLAG_LINK_UP) != 0);
  return 0;
}

VNET_HW_INTERFACE_LINK_UP_DOWN_FUNCTION (es_protect_hw_link_up_down);

static const char *es_protect_peer_arcs[][2] = {
  { "ip4-unicast", "es-protect-ip4-peer" },
  { "ip6-unicast", "es-protect-ip6-peer" },
};

static clib_error_t *
es_protect_sw_interface_add_del (vnet_main_t *vnm, u32 sw_if_index,
				 u32 is_add)
{
  es_protect_main_t *em = &es_protect_main;
  int i;

  if (is_add)
    {
      /* The BVIs mark the frames they route from an ES peer's tunnel */
      vnet_sw_interface_t *si = vnet_get_sw_interface (vnm, sw_if_index);
      if (si->type != VNET_SW_INTERFACE_TYPE_HARDWARE)
	return 0;
      vnet_hw_interface_t *hi = vnet_get_hw_interface (vnm, si->hw_if_index);
      vnet_device_class_t *dc =
	vnet_get_device_class (vnm, hi->dev_class_index);
      if (dc->name && !strcmp (dc->name, "BVI"))
	for (i = 0; i < ARRAY_LEN (es_protect_peer_arcs); i++)
	  vnet_feature_enable_disable (es_protect_peer_arcs[i][0],
				       es_protect_peer_arcs[i][1],
				       sw_if_index, 1, 0, 0);
      return 0;
    }
  if (sw_if_index < vec_len (em->ports) && em->ports[sw_if_index].in_use)
    {
      es_protect_port_t *port = &em->ports[sw_if_index];
      int isolated = vec_len (port->isolated) != 0;
      es_protect_port_path_set (port, ES_PROTECT_PATH_NA);
      vec_free (port->isolated);
      clib_memset (port, 0, sizeof (*port));
      if (isolated)
	es_protect_peer_marks_update ();
    }
  if (sw_if_index < vec_len (em->vlan_members))
    clib_memset (&em->vlan_members[sw_if_index], 0,
		 sizeof (em->vlan_members[0]));
  if (sw_if_index < vec_len (em->port_of))
    em->port_of[sw_if_index] = ~0;
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (es_protect_sw_interface_add_del);

/* Moves the ports whose wait to restore time has run out back */
static uword
es_protect_wtr_process (vlib_main_t *vm, vlib_node_runtime_t *rt,
			vlib_frame_t *f)
{
  es_protect_main_t *em = &es_protect_main;
  f64 timeout = 1e9;

  while (1)
    {
      vlib_process_wait_for_event_or_clock (vm, timeout);
      vlib_process_get_events (vm, 0);

      f64 now = vlib_time_now (vm), next = 0;
      es_protect_port_t *port;
      vec_foreach (port, em->ports)
	{
	  if (!port->in_use || port->wtr_deadline == 0)
	    continue;
	  if (now >= port->wtr_deadline)
	    es_protect_port_eval (port - em->ports, 1, -1);
	  if (port->wtr_deadline != 0 &&
	      (next == 0 || port->wtr_deadline < next))
	    next = port->wtr_deadline;
	}
      timeout = next == 0 ? 1e9 : clib_max (next - now, 1e-3);
    }
  return 0;
}

VLIB_REGISTER_NODE (es_protect_wtr_process_node) = {
  .function = es_protect_wtr_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "es-protect-wtr-process",
};

static clib_error_t *
es_protect_init (vlib_main_t *vm)
{
  es_protect_main_t *em = &es_protect_main;

  em->vlib_main = vm;
  em->vnet_main = vnet_get_main ();
  em->nhg_by_id = hash_create (0, sizeof (uword));
  em->bd_by_id = hash_create (0, sizeof (uword));
  vec_validate (em->peer_marks, 0);
  em->vxlan_dev_class_index = ~0;
  em->wtr_process_node_index = es_protect_wtr_process_node.index;
  return es_protect_api_hookup (vm);
}

VLIB_INIT_FUNCTION (es_protect_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "EVPN multihoming bridge port protection",
  .default_disabled = 1,
};

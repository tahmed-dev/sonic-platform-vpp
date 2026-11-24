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

#include <vlibapi/api.h>
#include <vlibmemory/api.h>
#include <vnet/ip/ip_types_api.h>
#include <vnet/ethernet/ethernet_types_api.h>
#include <vnet/format_fns.h>
#include <es_protect/es_protect.h>

#include <es_protect/es_protect.api_enum.h>
#include <es_protect/es_protect.api_types.h>

#define REPLY_MSG_ID_BASE es_protect_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

/* A message with n trailing elements must be long enough to hold them */
static int
es_protect_msg_fits (void *mp, uword fixed, u32 n, uword elt)
{
  return vl_msg_api_get_msg_length (mp) >= fixed + (u64) n * elt;
}

static int
es_protect_peer_decode (const vl_api_es_protect_peer_t *in,
			es_protect_peer_t *out)
{
  ip46_type_t src = ip_address_decode (&in->src, &out->src);
  ip46_type_t dst = ip_address_decode (&in->dst, &out->dst);

  if (src != dst)
    return VNET_API_ERROR_INVALID_ADDRESS_FAMILY;
  out->is_ip6 = dst == IP46_TYPE_IP6;
  out->udp_port = clib_net_to_host_u16 (in->udp_port);
  mac_address_decode (in->rmac, &out->rmac);
  return 0;
}

static void
vl_api_es_protect_nhg_set_t_handler (vl_api_es_protect_nhg_set_t *mp)
{
  vl_api_es_protect_nhg_set_reply_t *rmp;
  es_protect_peer_t *peers = 0, peer;
  u32 i, n = clib_net_to_host_u32 (mp->n_peers);
  int rv = 0;

  if (!es_protect_msg_fits (mp, sizeof (*mp), n, sizeof (mp->peers[0])))
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      goto out;
    }
  for (i = 0; i < n; i++)
    {
      clib_memset (&peer, 0, sizeof (peer));
      rv = es_protect_peer_decode (&mp->peers[i], &peer);
      if (rv)
	goto out;
      vec_add1 (peers, peer);
    }
  rv = es_protect_nhg_set (clib_net_to_host_u32 (mp->nhg_id), peers);
out:
  vec_free (peers);
  REPLY_MACRO (VL_API_ES_PROTECT_NHG_SET_REPLY);
}

static void
vl_api_es_protect_nhg_del_t_handler (vl_api_es_protect_nhg_del_t *mp)
{
  vl_api_es_protect_nhg_del_reply_t *rmp;
  int rv = es_protect_nhg_del (clib_net_to_host_u32 (mp->nhg_id));
  REPLY_MACRO (VL_API_ES_PROTECT_NHG_DEL_REPLY);
}

static void
vl_api_es_protect_bd_set_t_handler (vl_api_es_protect_bd_set_t *mp)
{
  vl_api_es_protect_bd_set_reply_t *rmp;
  mac_address_t rmac;
  int rv;

  mac_address_decode (mp->local_rmac, &rmac);
  rv = es_protect_bd_set (clib_net_to_host_u32 (mp->bd_id), mp->is_add,
			  clib_net_to_host_u32 (mp->l2_vni),
			  clib_net_to_host_u32 (mp->l3_vni), &rmac);
  REPLY_MACRO (VL_API_ES_PROTECT_BD_SET_REPLY);
}

static void
vl_api_es_protect_port_protection_set_t_handler (
  vl_api_es_protect_port_protection_set_t *mp)
{
  vl_api_es_protect_port_protection_set_reply_t *rmp;
  u8 path = ES_PROTECT_PATH_NA;
  int rv = 0;

  VALIDATE_SW_IF_INDEX (mp);
  rv = es_protect_port_protection_set (
    clib_net_to_host_u32 (mp->sw_if_index),
    clib_net_to_host_u32 (mp->nhg_id), mp->mode, mp->admin, mp->revertive,
    clib_net_to_host_u32 (mp->wtr_ms), &path);
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO2 (VL_API_ES_PROTECT_PORT_PROTECTION_SET_REPLY,
		({ rmp->state = path; }));
}

static void
vl_api_es_protect_port_state_get_t_handler (
  vl_api_es_protect_port_state_get_t *mp)
{
  vl_api_es_protect_port_state_get_reply_t *rmp;
  u8 path = ES_PROTECT_PATH_NA, primary_up = 0;
  int rv = 0;

  VALIDATE_SW_IF_INDEX (mp);
  rv = es_protect_port_state_get (clib_net_to_host_u32 (mp->sw_if_index),
				  &path, &primary_up);
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO2 (VL_API_ES_PROTECT_PORT_STATE_GET_REPLY, ({
		  rmp->state = path;
		  rmp->primary_up = primary_up;
		}));
}

static void
vl_api_es_protect_port_drop_set_t_handler (
  vl_api_es_protect_port_drop_set_t *mp)
{
  vl_api_es_protect_port_drop_set_reply_t *rmp;
  int rv = 0;

  VALIDATE_SW_IF_INDEX (mp);
  rv = es_protect_port_drop_set (clib_net_to_host_u32 (mp->sw_if_index),
				 mp->is_vlan_member,
				 mp->tunnel_term_bum_tx_drop, mp->rx_drop,
				 mp->tx_drop);
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO (VL_API_ES_PROTECT_PORT_DROP_SET_REPLY);
}

static void
vl_api_es_protect_port_isolation_set_t_handler (
  vl_api_es_protect_port_isolation_set_t *mp)
{
  vl_api_es_protect_port_isolation_set_reply_t *rmp;
  ip46_address_t *peers = 0, peer;
  u32 i, n = clib_net_to_host_u32 (mp->n_peers);
  int rv = 0;

  VALIDATE_SW_IF_INDEX (mp);
  if (!es_protect_msg_fits (mp, sizeof (*mp), n, sizeof (mp->peers[0])))
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      goto out;
    }
  for (i = 0; i < n; i++)
    {
      clib_memset (&peer, 0, sizeof (peer));
      ip_address_decode (&mp->peers[i], &peer);
      vec_add1 (peers, peer);
    }
  rv = es_protect_port_isolation_set (clib_net_to_host_u32 (mp->sw_if_index),
				      peers);
out:
  vec_free (peers);
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO (VL_API_ES_PROTECT_PORT_ISOLATION_SET_REPLY);
}

static void
vl_api_es_protect_intf_enable_disable_t_handler (
  vl_api_es_protect_intf_enable_disable_t *mp)
{
  vl_api_es_protect_intf_enable_disable_reply_t *rmp;
  int rv = 0;

  VALIDATE_SW_IF_INDEX (mp);
  rv = es_protect_intf_enable_disable (clib_net_to_host_u32 (mp->sw_if_index),
				       mp->enable);
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO (VL_API_ES_PROTECT_INTF_ENABLE_DISABLE_REPLY);
}

static void
vl_api_es_protect_group_if_create_t_handler (
  vl_api_es_protect_group_if_create_t *mp)
{
  vl_api_es_protect_group_if_create_reply_t *rmp;
  u32 sw_if_index = ~0;
  int rv = es_protect_group_if_create (clib_net_to_host_u32 (mp->nhg_id),
				       clib_net_to_host_u32 (mp->bd_id),
				       &sw_if_index);
  REPLY_MACRO2 (VL_API_ES_PROTECT_GROUP_IF_CREATE_REPLY,
		({ rmp->sw_if_index = clib_host_to_net_u32 (sw_if_index); }));
}

static void
vl_api_es_protect_group_if_delete_t_handler (
  vl_api_es_protect_group_if_delete_t *mp)
{
  vl_api_es_protect_group_if_delete_reply_t *rmp;
  int rv =
    es_protect_group_if_delete (clib_net_to_host_u32 (mp->sw_if_index));
  REPLY_MACRO (VL_API_ES_PROTECT_GROUP_IF_DELETE_REPLY);
}

static void
vl_api_want_es_protect_events_t_handler (vl_api_want_es_protect_events_t *mp)
{
  vl_api_want_es_protect_events_reply_t *rmp;
  int rv = es_protect_want_events (
    mp->client_index, clib_net_to_host_u32 (mp->pid), mp->enable);
  REPLY_MACRO (VL_API_WANT_ES_PROTECT_EVENTS_REPLY);
}

void
es_protect_send_event (u32 sw_if_index, u8 previous, u8 current, u8 reason)
{
  es_protect_main_t *em = &es_protect_main;
  es_protect_event_reg_t *reg;
  u32 *stale = 0, *index;

  pool_foreach (reg, em->event_regs)
    {
      vl_api_registration_t *vl_reg =
	vl_api_client_index_to_registration (reg->client_index);
      if (!vl_reg)
	{
	  vec_add1 (stale, reg - em->event_regs);
	  continue;
	}
      vl_api_es_protect_event_t *mp = vl_msg_api_alloc (sizeof (*mp));
      clib_memset (mp, 0, sizeof (*mp));
      mp->_vl_msg_id =
	clib_host_to_net_u16 (VL_API_ES_PROTECT_EVENT + em->msg_id_base);
      mp->client_index = reg->client_index;
      mp->pid = clib_host_to_net_u32 (reg->client_pid);
      mp->sw_if_index = clib_host_to_net_u32 (sw_if_index);
      mp->previous_state = previous;
      mp->current_state = current;
      mp->reason = reason;
      vl_api_send_msg (vl_reg, (u8 *) mp);
    }
  vec_foreach (index, stale)
    pool_put_index (em->event_regs, *index);
  vec_free (stale);
}

#include <es_protect/es_protect.api.c>

clib_error_t *
es_protect_api_hookup (vlib_main_t *vm)
{
  es_protect_main.msg_id_base = setup_message_id_table ();
  return 0;
}

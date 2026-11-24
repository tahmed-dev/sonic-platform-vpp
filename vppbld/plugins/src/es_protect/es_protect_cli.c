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

#include <es_protect/es_protect.h>

static u8 *
format_es_protect_peer (u8 *s, va_list *args)
{
  es_protect_peer_t *peer = va_arg (*args, es_protect_peer_t *);
  return format (s, "%U -> %U port %d rmac %U", format_ip46_address,
		 &peer->src, IP46_TYPE_ANY, format_ip46_address, &peer->dst,
		 IP46_TYPE_ANY, peer->udp_port, format_mac_address_t,
		 &peer->rmac);
}

static clib_error_t *
es_protect_show_command_fn (vlib_main_t *vm, unformat_input_t *input,
			    vlib_cli_command_t *cmd)
{
  es_protect_main_t *em = &es_protect_main;
  vnet_main_t *vnm = em->vnet_main;
  es_protect_nhg_t *nhg;
  es_protect_bd_t *bd;
  es_protect_port_t *port;
  es_protect_group_if_t *gi;
  es_protect_peer_t *peer;
  ip46_address_t *a;
  u32 i;

  pool_foreach (nhg, em->nhgs)
    {
      vlib_cli_output (vm, "group %u: %u peers", nhg->nhg_id,
		       vec_len (nhg->peers));
      vec_foreach (peer, nhg->peers)
	vlib_cli_output (vm, "  %U", format_es_protect_peer, peer);
    }
  pool_foreach (bd, em->bds)
    vlib_cli_output (vm, "bd %u: l2-vni %u l3-vni %u local-rmac %U",
		     bd->bd_id, bd->l2_vni, bd->l3_vni, format_mac_address_t,
		     &bd->local_rmac);
  vec_foreach (port, em->ports)
    {
      if (!port->in_use)
	continue;
      u32 sw_if_index = port - em->ports;
      vlib_cli_output (
	vm,
	"port %U: group %d mode %s admin %s path %U revertive %u wtr %ums%s "
	"tt-bum-tx-drop %u rx-drop %u tx-drop %u",
	format_vnet_sw_if_index_name, vnm, sw_if_index, (i32) port->nhg_id,
	port->mode == ES_PROTECT_MODE_HW ? "hardware" : "software",
	port->admin == ES_PROTECT_ADMIN_PRIMARY_    ? "primary" :
	port->admin == ES_PROTECT_ADMIN_PROTECTION_ ? "protection" :
						      "auto",
	format_es_protect_path, (u32) port->path, port->revertive,
	port->wtr_ms, port->wtr_deadline != 0 ? " (wtr running)" : "",
	port->tt_bum_tx_drop, port->rx_drop, port->tx_drop);
      vec_foreach (a, port->isolated)
	vlib_cli_output (vm, "  isolated from %U", format_ip46_address, a,
			 IP46_TYPE_ANY);
    }
  for (i = 0; i < vec_len (em->vlan_members); i++)
    {
      es_protect_vlan_member_t *vlan_member = &em->vlan_members[i];
      if (vlan_member->tt_bum_tx_drop || vlan_member->rx_drop ||
	  vlan_member->tx_drop)
	vlib_cli_output (vm,
			 "vlan member %U: tt-bum-tx-drop %u rx-drop %u "
			 "tx-drop %u",
			 format_vnet_sw_if_index_name, vnm, i,
			 vlan_member->tt_bum_tx_drop, vlan_member->rx_drop,
			 vlan_member->tx_drop);
    }
  for (i = 0; i < vec_len (em->port_of); i++)
    if (em->port_of[i] != ~0)
      vlib_cli_output (vm, "enabled on %U (port %U)",
		       format_vnet_sw_if_index_name, vnm, i,
		       format_vnet_sw_if_index_name, vnm, em->port_of[i]);
  pool_foreach (gi, em->group_ifs)
    vlib_cli_output (vm, "%U: group %u bd %u", format_vnet_sw_if_index_name,
		     vnm, gi->sw_if_index, gi->nhg_id, gi->bd_id);
  return 0;
}

VLIB_CLI_COMMAND (es_protect_show_command, static) = {
  .path = "show es-protect",
  .short_help = "show es-protect",
  .function = es_protect_show_command_fn,
};

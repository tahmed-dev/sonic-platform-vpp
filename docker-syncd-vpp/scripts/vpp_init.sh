#!/bin/bash
# Copyright (c) 2023 Cisco and/or its affiliates.
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at:
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

VPP_ENV_FILE=/etc/sonic/vpp/syncd_vpp_env
source $VPP_ENV_FILE

function error()
{
    echo "Error : $*" 1>&2
    exit 255
}

function upd_startup()
{
    [ "$DPDK_DISABLE" != "y" ] && echo "$*" >> $TMP_FILE
}

function pci_id()
{
    cat /sys/bus/pci/devices/$1/$2 2>/dev/null
}

# Legacy e1000 (8254x), the devices of Linux's e1000 driver. DPDK's em driver
# offers them two queues, but QEMU's e1000 has one, so what VPP sends on the
# second queue is never sent.
function is_e1000()
{
    [ "$(pci_id $1 vendor)" == "0x8086" ] || return 1
    case "$(pci_id $1 device)" in
	0x1000|0x1001|0x1004|0x1008|0x1009|0x100[c-f]|0x101[0-9a]|0x101[de]|0x102[6-8]|\
	0x107[5-9a-c]|0x108a|0x1099|0x10b5|0x2e6e) return 0 ;;
    esac
    return 1
}

function is_virtio_net()
{
    [ "$(pci_id $1 vendor)" == "0x1af4" ] && [[ " 0x1000 0x1041 " == *" $(pci_id $1 device) "* ]]
}

# Renders a "<stanza> { <feature> <on|off> ... }" block from a comma-separated
# <feature>=<on|off> list that a platform sets in /etc/sonic/vpp/syncd_vpp_env.
# $2 is the variable name, used only for the error message.
function add_feature_config()
{
    local stanza="$1" varname="$2" config="$3"
    local entry

    [ "x$config" == "x" ] && return 0

    echo "$stanza {" >> $TMP_FILE
    local IFS=","
    for entry in $config; do
	# Kept space-free ("host-xc=off") because the same value is also passed
	# via docker -e, which unlike the shell does not strip quotes.
	entry="${entry//[[:space:]]/}"
	[ "x$entry" == "x" ] && continue
	# Whitelisted rather than interpolated: this lands in a VPP config file,
	# where a stray brace would close the stanza and open an arbitrary one
	# such as unix { exec <file> }.
	[[ "$entry" =~ ^[a-z][a-z0-9-]*=(on|off|enable|disable)$ ]] || \
	    error "invalid $varname entry '$entry', expected <feature>=on|off"
	echo "    ${entry%%=*} ${entry##*=}" >> $TMP_FILE
    done
    echo "}" >> $TMP_FILE
}

if [ "$VPP_CONF_DB" == "y" ]; then
    /usr/bin/vpp -c /etc/sonic/vpp/startup.conf
    exit $?
fi

STARTUP_TMPL="/etc/vpp/startup.conf.tmpl"
HWIFNAME="bobm"

[ -f $STARTUP_TMPL ] || error "$STARTUP_TMPL file missing"

IFS=","
read -a portlist <<< """$VPP_DPDK_PORTS"""
unset IFS

[ ${#portlist[@]} -ge 1 ] || error "DPDK ports list empty"

TMP_FILE=$(tempfile -p vpp -s .conf)

STARTUP_CFG=$(tempfile -p vpp -s .cfg)

cp $STARTUP_TMPL $TMP_FILE || error "Failed to copy template file"

[ "$DPDK_DISABLE" == "y" ] && sed -i -e 's/plugin dpdk_plugin/#plugin dpdk_plugin/g' $TMP_FILE
[ "$NO_LINUX_NL" == "y" ] && sed -i -e 's/plugin linux_nl_plugin/#plugin linux_nl_plugin/g' $TMP_FILE

if [ "x$VPP_WORKERS" != "x" ]; then
    # 0 is allowed: VPP then forwards on vpp_main itself, with no dedicated worker thread.
    [[ "$VPP_WORKERS" =~ ^[0-9]+$ ]] || error "VPP_WORKERS must be a non-negative integer, got '$VPP_WORKERS'"
    sed -i -E -e "s/^([[:space:]]*)workers[[:space:]]+[0-9]+/\1workers $VPP_WORKERS/" $TMP_FILE
fi

WORKERS=$(sed -n -E 's/^[[:space:]]*workers[[:space:]]+([0-9]+).*/\1/p' $TMP_FILE | head -1)
THREADS=$((1 + ${WORKERS:-0}))

# VPP sees a DPDK port's link go down only when it polls the port's link
# state, every 3 s by default, and a failover waits as long. Seconds, at
# least 0.001.
VPP_LINK_POLL_INTERVAL=${VPP_LINK_POLL_INTERVAL:-0.1}
[[ "$VPP_LINK_POLL_INTERVAL" =~ ^[0-9]*\.?[0-9]+$ ]] && \
    awk -v s="$VPP_LINK_POLL_INTERVAL" 'BEGIN { exit !(s >= 0.001) }' || \
    error "VPP_LINK_POLL_INTERVAL must be a number of seconds, at least 0.001, got '$VPP_LINK_POLL_INTERVAL'"

# Every buffer the DPDK rings can hold comes from the pool: an RX ring stays
# full, and a TX ring frees its buffers only once nearly full. A pool smaller
# than its rings drains, and VPP then stops sending.
RX_DESC=1024     # VPP's num-rx-desc default
TX_DESC=4096
VIRTIO_DESC=256  # QEMU sizes the rings of virtio-net itself: rx/tx_queue_size, 256 by default
RING_BUF=0

IDX=0
upd_startup """dpdk {
	link-state-poll-interval $VPP_LINK_POLL_INTERVAL
	dev default {
	    num-tx-desc $TX_DESC
	}
	"""
for port in ${portlist[@]};
do
    if eval ip link show type veth dev $port >& /dev/null; then
	echo "create host-interface name $port" >> $STARTUP_CFG
	continue
    fi
    # VPP gives a port a TX queue per thread, unless told or the device has fewer.
    if is_e1000 $port; then
	upd_startup """
	dev $port {
	    name ${HWIFNAME}${IDX}
	    num-tx-queues 1
	}
	"""
	RING_BUF=$((RING_BUF + RX_DESC + TX_DESC))
    else
	upd_startup """
	dev $port {
	    name ${HWIFNAME}${IDX}
	}
	"""
	if is_virtio_net $port; then
	    RING_BUF=$((RING_BUF + VIRTIO_DESC * (1 + THREADS)))
	else
	    RING_BUF=$((RING_BUF + RX_DESC + TX_DESC * THREADS))
	fi
    fi
    IDX=$((IDX + 1))
done
upd_startup "}"

sed -i -e "s,VPP_STARTUP_CONFIG,$STARTUP_CFG,g" $TMP_FILE

# PERPORT_BUF is for the packets in flight, on top of the rings.
PERPORT_BUF=${PERPORT_BUF:=2048}
TOTBUF=$((PERPORT_BUF * SONIC_NUM_PORTS + RING_BUF))

echo "buffers {" >> $TMP_FILE
echo "    buffers-per-numa $TOTBUF" >> $TMP_FILE
[ "$DPDK_DISABLE" != "y" ] && echo "    page-size default-hugepage" >> $TMP_FILE
echo "}" >> $TMP_FILE

add_feature_config "sonic-ext" SONIC_EXT_CONFIG "$SONIC_EXT_CONFIG"
add_feature_config "ip-validate" IP_VALIDATE_CONFIG "$IP_VALIDATE_CONFIG"

if [ "$DPDK_DISABLE" != "y" ]; then
    # The buffer pool, at about 2.5 KiB a buffer, and DPDK's own memory
    NHPG=$((TOTBUF * 5 / 2 / 2048 + 8))
    [ $NHPG -ge 12 ] || NHPG=12
    echo $NHPG > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
fi

cat $TMP_FILE

/usr/bin/vpp -c ${TMP_FILE}

rm -f $TMP_FILE $STARTUP_CFG

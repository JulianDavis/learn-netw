#!/bin/bash
# Reference solution for lab 12.3. Run as root from the root namespace.
spi() { python3 -c 'import json, sys; print(hex(json.load(open("/run/netlab/state.json"))["data"]["spi"][sys.argv[1]]))' "$1"; }
key() { echo "0x$(head -c 20 /dev/urandom | od -An -tx1 | tr -d ' \n')"; }

A=198.51.100.1 B=203.0.113.1
LAN_A=10.12.31.0/24 LAN_B=10.12.32.0/24
PORT=7012
# AES-GCM as an AEAD: 16 bytes of key and 4 of salt, 128-bit integrity value.
ALGO='rfc4106(gcm(aes))'

# Four security associations. An SA is one direction, and both ends hold the
# same entry: the sender to encrypt, the receiver to decrypt. reqid ties a
# policy's template to the SAs meant for it (1: tunnel, 2: transport).
# replay-window is 0 unless given, and 0 means that the receiver does not
# check sequence numbers at all.
k_ab=$(key) k_ba=$(key) t_ab=$(key) t_ba=$(key)
for n in ra rb; do
    ip -n $n xfrm state add src $A dst $B proto esp spi "$(spi tun_ab)" reqid 1 replay-window 64 mode tunnel aead "$ALGO" "$k_ab" 128
    ip -n $n xfrm state add src $B dst $A proto esp spi "$(spi tun_ba)" reqid 1 replay-window 64 mode tunnel aead "$ALGO" "$k_ba" 128
    ip -n $n xfrm state add src $A dst $B proto esp spi "$(spi tr_ab)" reqid 2 replay-window 64 mode transport aead "$ALGO" "$t_ab" 128
    ip -n $n xfrm state add src $B dst $A proto esp spi "$(spi tr_ba)" reqid 2 replay-window 64 mode transport aead "$ALGO" "$t_ba" 128
done

# Tunnel mode. On each router: what leaves for the other LAN must be wrapped
# (out); what is forwarded from the other LAN must have arrived wrapped (fwd);
# the same for packets addressed to the router itself (in).
tunnel() {  # node, own address, peer address, own LAN, peer LAN
    ip -n $1 xfrm policy add src $4 dst $5 dir out tmpl src $2 dst $3 proto esp reqid 1 mode tunnel
    ip -n $1 xfrm policy add src $5 dst $4 dir fwd tmpl src $3 dst $2 proto esp reqid 1 mode tunnel
    ip -n $1 xfrm policy add src $5 dst $4 dir in  tmpl src $3 dst $2 proto esp reqid 1 mode tunnel
}
tunnel ra $A $B $LAN_A $LAN_B
tunnel rb $B $A $LAN_B $LAN_A

# Transport mode, for one TCP port between the routers themselves. No tmpl
# addresses: in transport mode the packet's own addresses are used.
ip -n ra xfrm policy add src $A dst $B proto tcp dport $PORT dir out tmpl proto esp reqid 2 mode transport
ip -n ra xfrm policy add src $B dst $A proto tcp sport $PORT dir in  tmpl proto esp reqid 2 mode transport
ip -n rb xfrm policy add src $B dst $A proto tcp sport $PORT dir out tmpl proto esp reqid 2 mode transport
ip -n rb xfrm policy add src $A dst $B proto tcp dport $PORT dir in  tmpl proto esp reqid 2 mode transport

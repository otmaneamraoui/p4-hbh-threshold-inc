#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
#
# Send an IPv6 packet with a custom Hop-by-Hop extension header.
#
# The HBH header contains one experimental TLV option:
#   type   = 30
#   length = 2
#   value  = <user-supplied 16-bit integer>
#
# The P4 switch will:
#   - FORWARD the packet if value > 10
#   - DROP    the packet if value <= 10
#
# Usage:
#   python3 send_ipv6_hbh.py <dst_ipv6> <hbh_value> "<message>"
#
# Examples:
#   python3 send_ipv6_hbh.py 2001:db8:3::3 42 "hello"   # forwarded
#   python3 send_ipv6_hbh.py 2001:db8:3::3 5  "hello"   # dropped

import random
import struct
import sys

from scapy.all import (
    Ether, IPv6, IPv6ExtHdrHopByHop, TCP,
    get_if_hwaddr, get_if_list, sendp
)
from scapy.layers.inet6 import HBHOptUnknown


def get_if():
    for i in get_if_list():
        if "eth0" in i:
            return i
    print("Cannot find eth0 interface")
    exit(1)


def build_custom_option(value: int):
    """
    Build a raw HBH TLV option with:
      type   = 30  (0x1E, experimental)
      length = 2
      value  = 16-bit big-endian integer

    Scapy's HBHOptUnknown lets us inject arbitrary TLV options.
    The 'optdata' field contains only the value bytes (not type/length,
    which Scapy writes separately).
    """
    raw_value = struct.pack("!H", value)   # big-endian 16-bit
    return HBHOptUnknown(otype=30, optdata=raw_value)


def main():
    if len(sys.argv) < 4:
        print('Usage: send_ipv6_hbh.py <dst_ipv6> <hbh_value> "<message>"')
        print('  hbh_value > 10  → packet is FORWARDED by the switch')
        print('  hbh_value <= 10 → packet is DROPPED   by the switch')
        exit(1)

    dst_addr  = sys.argv[1]
    hbh_value = int(sys.argv[2])
    message   = sys.argv[3]
    iface     = get_if()

    print("Sending IPv6+HBH on interface %s to %s  (HBH value=%d)" % (
          iface, dst_addr, hbh_value))

    if hbh_value > 10:
        print("  → Switch should FORWARD this packet (value > 10)")
    else:
        print("  → Switch should DROP this packet (value <= 10)")

    custom_opt = build_custom_option(hbh_value)

    pkt = (
        Ether(src=get_if_hwaddr(iface), dst="ff:ff:ff:ff:ff:ff")
        / IPv6(dst=dst_addr)
        / IPv6ExtHdrHopByHop(options=[custom_opt])
        / TCP(dport=1234, sport=random.randint(49152, 65535))
        / message
    )
    pkt.show2()
    sendp(pkt, iface=iface, verbose=False)


if __name__ == "__main__":
    main()

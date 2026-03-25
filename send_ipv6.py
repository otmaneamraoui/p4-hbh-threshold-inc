#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Send a plain IPv6/TCP packet (no HBH extension header).
# Usage: python3 send_ipv6.py <dst_ipv6> "<message>"
import random
import sys

from scapy.all import IPv6, TCP, Ether, get_if_hwaddr, get_if_list, sendp


def get_if():
    for i in get_if_list():
        if "eth0" in i:
            return i
    print("Cannot find eth0 interface")
    exit(1)


def main():
    if len(sys.argv) < 3:
        print('Usage: send_ipv6.py <destination IPv6> "<message>"')
        exit(1)

    dst_addr = sys.argv[1]
    iface    = get_if()

    print("Sending plain IPv6 on interface %s to %s" % (iface, dst_addr))
    pkt = (
        Ether(src=get_if_hwaddr(iface), dst="ff:ff:ff:ff:ff:ff")
        / IPv6(dst=dst_addr)
        / TCP(dport=1234, sport=random.randint(49152, 65535))
        / sys.argv[2]
    )
    pkt.show2()
    sendp(pkt, iface=iface, verbose=False)


if __name__ == "__main__":
    main()

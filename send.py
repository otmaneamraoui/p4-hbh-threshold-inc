#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Send an IPv4/TCP packet with a text payload.
# Usage: python3 send.py <dst_ipv4> "<message>"
import random
import socket
import sys

from scapy.all import IP, TCP, Ether, get_if_hwaddr, get_if_list, sendp


def get_if():
    for i in get_if_list():
        if "eth0" in i:
            return i
    print("Cannot find eth0 interface")
    exit(1)


def main():
    if len(sys.argv) < 3:
        print('Usage: send.py <destination IPv4> "<message>"')
        exit(1)

    addr  = socket.gethostbyname(sys.argv[1])
    iface = get_if()

    print("Sending IPv4 on interface %s to %s" % (iface, addr))
    pkt = (
        Ether(src=get_if_hwaddr(iface), dst="ff:ff:ff:ff:ff:ff")
        / IP(dst=addr)
        / TCP(dport=1234, sport=random.randint(49152, 65535))
        / sys.argv[2]
    )
    pkt.show2()
    sendp(pkt, iface=iface, verbose=False)


if __name__ == "__main__":
    main()

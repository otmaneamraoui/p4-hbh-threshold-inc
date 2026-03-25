#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
#
# Listen on eth0 and print every TCP packet arriving on port 1234.
# Detects IPv4, plain IPv6, and IPv6 with Hop-by-Hop extension header.
# For HBH packets it tries to extract and display the custom option value.
#
# Usage (run inside a Mininet xterm):
#   python3 receive.py

import os
import sys
import struct

from scapy.all import sniff, TCP
from scapy.layers.inet  import IP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrHopByHop

# Our custom HBH option type
HBH_CUSTOM_TYPE = 30


def extract_hbh_value(pkt):
    """
    Walk the HBH options list and return the value of the first
    option with type == HBH_CUSTOM_TYPE, or None if not found.
    """
    if IPv6ExtHdrHopByHop not in pkt:
        return None

    hbh = pkt[IPv6ExtHdrHopByHop]
    for opt in hbh.options:
        # Scapy stores unknown options as HBHOptUnknown
        # otype == 30 is our custom option
        if hasattr(opt, "otype") and opt.otype == HBH_CUSTOM_TYPE:
            raw = bytes(opt.optdata)
            if len(raw) >= 2:
                # Big-endian 16-bit value
                return struct.unpack("!H", raw[:2])[0]
    return None


def handle_pkt(pkt):
    # Only care about TCP packets on destination port 1234
    if TCP not in pkt or pkt[TCP].dport != 1234:
        return

    print("\n" + "=" * 60)

    if IP in pkt:
        # ── IPv4 packet ──────────────────────────────────────────
        print("got an IPv4 packet")
        print("  src: %s  →  dst: %s" % (pkt[IP].src, pkt[IP].dst))

    elif IPv6 in pkt:
        if IPv6ExtHdrHopByHop in pkt:
            # ── IPv6 + HBH extension header ──────────────────────
            hbh_val = extract_hbh_value(pkt)
            if hbh_val is not None:
                print("got an IPv6 + HBH packet  (custom option value = %d)" % hbh_val)
                if hbh_val > 10:
                    print("  → value > 10: packet was FORWARDED by the switch")
                else:
                    # If we receive this, the switch did NOT drop it
                    # (shouldn't happen with correct P4 logic)
                    print("  → value <= 10: packet should have been DROPPED!")
            else:
                print("got an IPv6 + HBH packet  (no custom option found)")
        else:
            # ── Plain IPv6 packet ─────────────────────────────────
            print("got a plain IPv6 packet")

        print("  src: %s  →  dst: %s" % (pkt[IPv6].src, pkt[IPv6].dst))

    else:
        print("got an unknown packet")

    pkt.show2()
    sys.stdout.flush()


def main():
    ifaces = [i for i in os.listdir("/sys/class/net/") if "eth" in i]
    if not ifaces:
        print("No eth interface found")
        exit(1)
    iface = ifaces[0]
    print("Sniffing on %s  (waiting for TCP port 1234 packets...)" % iface)
    sys.stdout.flush()
    sniff(iface=iface, prn=handle_pkt)


if __name__ == "__main__":
    main()

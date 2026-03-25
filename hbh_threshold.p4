// SPDX-License-Identifier: Apache-2.0
/* -*- P4_16 -*- */
#include <core.p4>
#include <v1model.p4>

// ─── EtherTypes ───
const bit<16> TYPE_IPV4 = 0x0800;
const bit<16> TYPE_IPV6 = 0x86DD;

// IPv6 Next Header values
const bit<8> NH_HBH  = 0;   // Hop-by-Hop Options
const bit<8> NH_TCP  = 6;
const bit<8> NH_UDP  = 17;

// Custom HBH TLV option
const bit<8>  HBH_CUSTOM_TYPE   = 30;  // experimental type
const bit<8>  HBH_CUSTOM_LENGTH = 2;   // 2 bytes of value

// Threshold: value <= 10 → drop, value > 10 → forward
const bit<16> HBH_THRESHOLD = 10;

/*************************************************************************
*********************** H E A D E R S  ***********************************
*************************************************************************/

typedef bit<9>   egressSpec_t;
typedef bit<48>  macAddr_t;
typedef bit<32>  ip4Addr_t;
typedef bit<128> ip6Addr_t;

header ethernet_t {
    macAddr_t dstAddr;
    macAddr_t srcAddr;
    bit<16>   etherType;
}

header ipv4_t {
    bit<4>    version;
    bit<4>    ihl;
    bit<8>    diffserv;
    bit<16>   totalLen;
    bit<16>   identification;
    bit<3>    flags;
    bit<13>   fragOffset;
    bit<8>    ttl;
    bit<8>    protocol;
    bit<16>   hdrChecksum;
    ip4Addr_t srcAddr;
    ip4Addr_t dstAddr;
}

header ipv6_t {
    bit<4>    version;
    bit<8>    trafficClass;
    bit<20>   flowLabel;
    bit<16>   payloadLen;
    bit<8>    nextHeader;   // 0 = HBH present
    bit<8>    hopLimit;
    ip6Addr_t srcAddr;
    ip6Addr_t dstAddr;
}

// HBH extension header base (first 2 bytes)
// nextHeader: protocol after HBH
// hdrExtLen:  length of HBH header in 8-octet units, not counting the first 8
header hbh_base_t {
    bit<8> nextHeader;
    bit<8> hdrExtLen;   // 0 means the HBH header is exactly 8 bytes long
}

// Our custom TLV option (type=30, length=2, value=16 bits)
header hbh_option_t {
    bit<8>  optType;    // must be 30
    bit<8>  optLen;     // must be 2
    bit<16> optValue;   // the threshold value we inspect
}

// Metadata carries results of parsing decisions into ingress
struct metadata {
    bit<1>  has_hbh;         // 1 if HBH extension header was present
    bit<1>  has_custom_hbh;  // 1 if our custom TLV option was found
    bit<16> hbh_value;       // value extracted from the custom option
}

struct headers {
    ethernet_t  ethernet;
    ipv4_t      ipv4;
    ipv6_t      ipv6;
    hbh_base_t  hbh_base;    // first 2 bytes of HBH ext header
    hbh_option_t hbh_option; // our custom TLV
}

/*************************************************************************
*********************** P A R S E R  *************************************
*************************************************************************/

parser MyParser(packet_in packet,
                out headers hdr,
                inout metadata meta,
                inout standard_metadata_t standard_metadata) {

    state start {
        // Initialise metadata
        meta.has_hbh        = 0;
        meta.has_custom_hbh = 0;
        meta.hbh_value      = 0;
        transition parse_ethernet;
    }

    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            TYPE_IPV4: parse_ipv4;
            TYPE_IPV6: parse_ipv6;
            default:   accept;
        }
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition accept;
    }

    state parse_ipv6 {
        packet.extract(hdr.ipv6);
        transition select(hdr.ipv6.nextHeader) {
            NH_HBH:  parse_hbh;  // Hop-by-Hop extension header follows
            default: accept;
        }
    }

    // Parse the HBH extension header base (nextHeader + hdrExtLen)
    state parse_hbh {
        packet.extract(hdr.hbh_base);
        meta.has_hbh = 1;
        // We assume the first option is our custom TLV.
        // In a real implementation you would loop over options,
        // but P4_16 / v1model does not support loops.
        transition parse_hbh_option;
    }

    // Parse the first TLV option and check if it is our custom one
    state parse_hbh_option {
        packet.extract(hdr.hbh_option);
        transition select(hdr.hbh_option.optType) {
            HBH_CUSTOM_TYPE: parse_custom_option; // type 30 → our option
            default:         accept;               // unknown option, stop
        }
    }

    // Custom option confirmed — record value in metadata
    state parse_custom_option {
        meta.has_custom_hbh = 1;
        meta.hbh_value      = hdr.hbh_option.optValue;
        transition accept;
    }
}

/*************************************************************************
************   C H E C K S U M    V E R I F I C A T I O N   *************
*************************************************************************/

control MyVerifyChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}

/*************************************************************************
**************  I N G R E S S   P R O C E S S I N G   *******************
*************************************************************************/

control MyIngress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {

    action drop() {
        mark_to_drop(standard_metadata);
    }

    // Forward IPv4: set output port, rewrite dst MAC, decrement TTL
    action ipv4_forward(macAddr_t dstAddr, egressSpec_t port) {
        standard_metadata.egress_spec = port;
        hdr.ethernet.dstAddr = dstAddr;
        hdr.ipv4.ttl = hdr.ipv4.ttl - 1;
    }

    // Forward IPv6: set output port, rewrite dst MAC, decrement hopLimit
    action ipv6_forward(macAddr_t dstAddr, egressSpec_t port) {
        standard_metadata.egress_spec = port;
        hdr.ethernet.dstAddr = dstAddr;
        hdr.ipv6.hopLimit = hdr.ipv6.hopLimit - 1;
    }

    // LPM table for IPv4 destination lookup
    table ipv4_lpm {
        key = { hdr.ipv4.dstAddr: lpm; }
        actions = { ipv4_forward; drop; NoAction; }
        size = 1024;
        default_action = drop();
    }

    // LPM table for IPv6 destination lookup
    table ipv6_lpm {
        key = { hdr.ipv6.dstAddr: lpm; }
        actions = { ipv6_forward; drop; NoAction; }
        size = 1024;
        default_action = drop();
    }

    apply {
        // ── IPv4 ──────────────────────────────────────────────────────
        if (hdr.ipv4.isValid()) {
            ipv4_lpm.apply();
        }

        // ── IPv6 ──────────────────────────────────────────────────────
        if (hdr.ipv6.isValid()) {

            if (meta.has_custom_hbh == 1) {
                // Packet has our custom HBH option → apply threshold
                if (meta.hbh_value > HBH_THRESHOLD) {
                    // value > 10: forward normally
                    ipv6_lpm.apply();
                } else {
                    // value <= 10: drop
                    drop();
                }
            } else {
                // IPv6 without our custom HBH option → forward normally
                ipv6_lpm.apply();
            }
        }
    }
}

/*************************************************************************
****************  E G R E S S   P R O C E S S I N G   *******************
*************************************************************************/

control MyEgress(inout headers hdr,
                 inout metadata meta,
                 inout standard_metadata_t standard_metadata) {
    apply { }
}

/*************************************************************************
*************   C H E C K S U M    C O M P U T A T I O N   **************
*************************************************************************/

control MyComputeChecksum(inout headers hdr, inout metadata meta) {
    apply {
        // IPv4 requires header checksum recomputation after TTL decrement.
        // IPv6 has no header checksum.
        update_checksum(
            hdr.ipv4.isValid(),
            { hdr.ipv4.version,
              hdr.ipv4.ihl,
              hdr.ipv4.diffserv,
              hdr.ipv4.totalLen,
              hdr.ipv4.identification,
              hdr.ipv4.flags,
              hdr.ipv4.fragOffset,
              hdr.ipv4.ttl,
              hdr.ipv4.protocol,
              hdr.ipv4.srcAddr,
              hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16);
    }
}

/*************************************************************************
***********************  D E P A R S E R  ********************************
*************************************************************************/

control MyDeparser(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);    // always present
        packet.emit(hdr.ipv4);        // only if IPv4 packet
        packet.emit(hdr.ipv6);        // only if IPv6 packet
        packet.emit(hdr.hbh_base);    // only if HBH ext header was parsed
        packet.emit(hdr.hbh_option);  // only if custom TLV was parsed
        // P4 emits a header only when it is valid — no explicit if needed
    }
}

/*************************************************************************
***********************  S W I T C H  ************************************
*************************************************************************/

V1Switch(
    MyParser(),
    MyVerifyChecksum(),
    MyIngress(),
    MyEgress(),
    MyComputeChecksum(),
    MyDeparser()
) main;

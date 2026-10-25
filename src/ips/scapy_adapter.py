"""Scapy -> :class:`PacketInfo` conversion.

This is the *only* place Scapy packets are turned into the internal packet
record. The offline PCAP extractor and the live sniffer both call
:func:`to_packet_info`, guaranteeing that a packet read from a file and the same
packet seen on the wire become byte-identical feature inputs.
"""

from __future__ import annotations

from typing import Optional

from scapy.layers.inet import IP, TCP, UDP

from .flow import PacketInfo


def to_packet_info(pkt) -> Optional[PacketInfo]:
    """Convert a Scapy packet to a :class:`PacketInfo`, or ``None`` to skip.

    Only IPv4 TCP/UDP/other-IP packets are handled; anything without an IP
    layer (ARP, pure L2, IPv6) is skipped by returning ``None``.
    """
    if IP not in pkt:
        return None
    ip = pkt[IP]
    proto = int(ip.proto)
    src_port = 0
    dst_port = 0
    tcp_flags: Optional[int] = None

    if proto == 6 and TCP in pkt:
        tcp = pkt[TCP]
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        tcp_flags = int(tcp.flags)
    elif proto == 17 and UDP in pkt:
        udp = pkt[UDP]
        src_port = int(udp.sport)
        dst_port = int(udp.dport)

    # ip.len is the IP total length; fall back to wire length if absent.
    length = int(ip.len) if ip.len else len(pkt)

    return PacketInfo(
        ts=float(pkt.time),
        src_ip=str(ip.src),
        dst_ip=str(ip.dst),
        src_port=src_port,
        dst_port=dst_port,
        proto=proto,
        length=length,
        tcp_flags=tcp_flags,
    )

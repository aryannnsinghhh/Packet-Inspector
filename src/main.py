import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), 'include'))
from pcap_reader import PcapReader, RawPacket
from packet_parser import PacketParser, ParsedPacket, EtherType


def printPacketSummary(pkt, num):
    # Format timestamp
    print(f'\n========== Packet #{num} ==========')
    print('Time:', time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(pkt.timestamp_sec)) + f'.{pkt.timestamp_usec:06d}')

    # Ethernet layer
    print('\n[Ethernet]')
    print(f'  Source MAC:      {pkt.src_mac}')
    print(f'  Destination MAC: {pkt.dest_mac}')
    print(f'  EtherType:       0x{pkt.ether_type:04x}', end='')
    print(' (IPv4)' if pkt.ether_type == EtherType.IPv4 else ' (IPv6)' if pkt.ether_type == EtherType.IPv6 else ' (ARP)' if pkt.ether_type == EtherType.ARP else '')

    # IP layer
    if pkt.has_ip:
        print(f'\n[IPv{pkt.ip_version}]')
        print(f'  Source IP:      {pkt.src_ip}')
        print(f'  Destination IP: {pkt.dest_ip}')
        print(f'  Protocol:       {PacketParser.protocolToString(pkt.protocol)}')
        print(f'  TTL:            {pkt.ttl}')

    # TCP layer
    if pkt.has_tcp:
        print('\n[TCP]')
        print(f'  Source Port:      {pkt.src_port}')
        print(f'  Destination Port: {pkt.dest_port}')
        print(f'  Sequence Number:  {pkt.seq_number}')
        print(f'  Ack Number:       {pkt.ack_number}')
        print(f'  Flags:            {PacketParser.tcpFlagsToString(pkt.tcp_flags)}')

    # UDP layer
    if pkt.has_udp:
        print('\n[UDP]')
        print(f'  Source Port:      {pkt.src_port}')
        print(f'  Destination Port: {pkt.dest_port}')

    # Payload info
    if pkt.payload_length > 0:
        # Print first 32 bytes of payload as hex (if present)
        prev = ' '.join(f'{b:02x}' for b in (pkt.payload_data or b'')[:32])
        print('\n[Payload]')
        print(f'  Length: {pkt.payload_length} bytes')
        print('  Preview:', prev + (' ...' if pkt.payload_length > 32 else ''))


def printUsage(p):
    print(f'Usage: {p} <pcap_file> [max_packets]')


def main(argv=None):
    argv = sys.argv if argv is None else argv
    print('====================================\n     Packet Analyzer v1.0\n====================================\n')

    # Check command line arguments
    if len(argv) < 2:
        printUsage(argv[0])
        return 1

    max_packets = int(argv[2]) if len(argv) >= 3 else -1  # -1 means no limit
    r = PcapReader()

    # Open the PCAP file
    if not r.open(argv[1]):
        return 1

    # Read and parse packets
    print('\n--- Reading packets ---')
    raw = RawPacket()
    parsed = ParsedPacket()
    count = 0
    errors = 0

    while r.readNextPacket(raw):
        count += 1
        if PacketParser.parse(raw, parsed):
            printPacketSummary(parsed, count)
        else:
            print(f'Warning: Failed to parse packet #{count}', file=sys.stderr)
            errors += 1

        # Check if we've reached the limit
        if max_packets > 0 and count >= max_packets:
            print(f'\n(Stopped after {max_packets} packets)')
            break

    # Summary
    print(f'\n====================================\nSummary:\n  Total packets read:  {count}\n  Parse errors:        {errors}\n====================================')
    r.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

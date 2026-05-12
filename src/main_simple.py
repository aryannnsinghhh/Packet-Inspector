import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), 'include'))
from pcap_reader import PcapReader, RawPacket
from packet_parser import PacketParser, ParsedPacket
from sni_extractor import SNIExtractor


# Simple single-threaded test version
def main(argv=None):
    argv = sys.argv if argv is None else argv
    if len(argv) < 2:
        print(f'Usage: {argv[0]} <pcap_file>', file=sys.stderr)
        return 1

    r = PcapReader()
    if not r.open(argv[1]):
        return 1

    raw = RawPacket()
    parsed = ParsedPacket()
    count = 0
    tls = 0
    print('Processing packets...')

    while r.readNextPacket(raw):
        count += 1
        if not PacketParser.parse(raw, parsed) or not parsed.has_ip:
            continue

        print(f'Packet {count}: {parsed.src_ip}:{parsed.src_port} -> {parsed.dest_ip}:{parsed.dest_port}', end='')

        # Try SNI extraction for HTTPS packets
        if parsed.has_tcp and parsed.dest_port == 443 and parsed.payload_length > 0:
            # Calculate payload offset
            payload_offset = 14  # Ethernet
            payload_offset += (raw.data[14] & 15) * 4
            if payload_offset + 12 < len(raw.data):
                payload_offset += ((raw.data[payload_offset + 12] >> 4) & 15) * 4
                if payload_offset < len(raw.data):
                    sni = SNIExtractor.extract(raw.data[payload_offset:], len(raw.data) - payload_offset)
                    if sni:
                        print(f' [SNI: {sni}]', end='')
                        tls += 1
        print()

    print(f'\nTotal packets: {count}\nSNI extracted: {tls}')
    r.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

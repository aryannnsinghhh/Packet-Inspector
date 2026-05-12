import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), 'include'))
from dpi_types import FiveTuple, AppType, appTypeToString, sniToAppType
from packet_parser import PacketParser, ParsedPacket
from pcap_reader import PcapReader, RawPacket
from sni_extractor import SNIExtractor, HTTPHostExtractor


# Working DPI Engine - Simplified but functional
class Flow:
    # Simplified connection tracking
    def __init__(self):
        self.tuple = FiveTuple()
        self.app_type = AppType.UNKNOWN
        self.sni = ''
        self.packets = 0
        self.bytes = 0
        self.blocked = False


class BlockingRules:
    # Blocking rules
    def __init__(self):
        self.blocked_ips = set()
        self.blocked_apps = set()
        self.blocked_domains = []  # Simple substring match

    @staticmethod
    def parseIP(ip):
        r = 0
        o = 0
        sh = 0
        for c in ip:
            if c == '.':
                r |= o << sh
                sh += 8
                o = 0
            elif '0' <= c <= '9':
                o = o * 10 + ord(c) - 48
        return r | (o << sh)

    def blockIP(self, ip):
        self.blocked_ips.add(self.parseIP(ip))
        print(f'[Rules] Blocked IP: {ip}')

    def blockApp(self, app):
        for i in range(int(AppType.APP_COUNT)):
            if appTypeToString(AppType(i)) == app:
                self.blocked_apps.add(AppType(i))
                print(f'[Rules] Blocked app: {app}')
                return
        print(f'[Rules] Unknown app: {app}', file=sys.stderr)

    def blockDomain(self, d):
        self.blocked_domains.append(d)
        print(f'[Rules] Blocked domain: {d}')

    def isBlocked(self, src_ip, app, sni):
        return src_ip in self.blocked_ips or app in self.blocked_apps or any(d in sni for d in self.blocked_domains)


def parseIP(ip):
    return BlockingRules.parseIP(ip)


def printUsage(p):
    print(f'Usage: {p} <input.pcap> <output.pcap> [--block-ip ip] [--block-app app] [--block-domain dom]')


def main(argv=None):
    argv = sys.argv if argv is None else argv
    if len(argv) < 3:
        printUsage(argv[0])
        return 1

    rules = BlockingRules()
    i = 3

    # Parse options
    while i < len(argv):
        if argv[i] == '--block-ip' and i + 1 < len(argv):
            i += 1
            rules.blockIP(argv[i])
        elif argv[i] == '--block-app' and i + 1 < len(argv):
            i += 1
            rules.blockApp(argv[i])
        elif argv[i] == '--block-domain' and i + 1 < len(argv):
            i += 1
            rules.blockDomain(argv[i])
        i += 1

    print('\nDPI ENGINE v1.0\n')

    # Open input
    reader = PcapReader()
    if not reader.open(argv[1]):
        return 1

    # Open output
    try:
        out = open(argv[2], 'wb')
    except OSError:
        print('Error: Cannot open output file', file=sys.stderr)
        return 1

    # Write PCAP header
    hdr = reader.getGlobalHeader()
    out.write(hdr.raw)

    # Flow table
    flows = {}

    # Statistics
    total = forwarded = dropped = 0
    app_stats = {}
    raw = RawPacket()
    parsed = ParsedPacket()
    print('[DPI] Processing packets...')

    while reader.readNextPacket(raw):
        total += 1
        if not PacketParser.parse(raw, parsed) or not parsed.has_ip or (not parsed.has_tcp and not parsed.has_udp):
            continue

        # Create five-tuple
        tup = FiveTuple(parseIP(parsed.src_ip), parseIP(parsed.dest_ip), parsed.src_port, parsed.dest_port, parsed.protocol)

        # Get or create flow
        flow = flows.setdefault(tup, Flow())
        if flow.packets == 0:
            flow.tuple = tup
        flow.packets += 1
        flow.bytes += len(raw.data)

        # Try SNI extraction - even for flows already marked as generic HTTPS
        if flow.app_type in (AppType.UNKNOWN, AppType.HTTPS) and not flow.sni and parsed.has_tcp and parsed.dest_port == 443:
            off = 14 + (raw.data[14] & 15) * 4
            if off + 12 < len(raw.data):
                if len(raw.data) - off > 5:  # Minimum TLS record header
                    off += ((raw.data[off + 12] >> 4) & 15) * 4
                    sni = SNIExtractor.extract(raw.data[off:], len(raw.data) - off) if off < len(raw.data) else None
                else:
                    sni = None
            else:
                sni = None
            if sni:
                flow.sni = sni
                flow.app_type = sniToAppType(sni)

        # HTTP Host extraction
        if flow.app_type in (AppType.UNKNOWN, AppType.HTTP) and not flow.sni and parsed.has_tcp and parsed.dest_port == 80:
            off = 14 + (raw.data[14] & 15) * 4
            if off + 12 < len(raw.data):
                off += ((raw.data[off + 12] >> 4) & 15) * 4
                host = HTTPHostExtractor.extract(raw.data[off:], len(raw.data) - off) if off < len(raw.data) else None
            else:
                host = None
            if host:
                flow.sni = host
                flow.app_type = sniToAppType(host)

        # DNS classification
        if flow.app_type == AppType.UNKNOWN and (parsed.dest_port == 53 or parsed.src_port == 53):
            flow.app_type = AppType.DNS

        # Port-based fallback
        if flow.app_type == AppType.UNKNOWN:
            flow.app_type = AppType.HTTPS if parsed.dest_port == 443 else AppType.HTTP if parsed.dest_port == 80 else flow.app_type

        # Check blocking rules
        if not flow.blocked:
            flow.blocked = rules.isBlocked(tup.src_ip, flow.app_type, flow.sni)

        # Update app stats
        app_stats[flow.app_type] = app_stats.get(flow.app_type, 0) + 1

        # Forward or drop
        if flow.blocked:
            dropped += 1
        else:
            forwarded += 1
            # Write to output
            out.write(struct.pack('<IIII', raw.header.ts_sec, raw.header.ts_usec, len(raw.data), len(raw.data)))
            out.write(raw.data)

    reader.close()
    out.close()

    # Print report
    print(f'\nPROCESSING REPORT\nTotal Packets: {total}\nForwarded: {forwarded}\nDropped: {dropped}\nActive Flows: {len(flows)}\nAPPLICATION BREAKDOWN')

    # Sort by count
    for app, c in sorted(app_stats.items(), key=lambda x: x[1], reverse=True):
        print(f'{appTypeToString(app):15} {c:8d} {100.0 * c / total if total else 0:5.1f}%')

    print('\n[Detected Applications/Domains]')

    # List unique SNIs
    for sni, app in {f.sni: f.app_type for f in flows.values() if f.sni}.items():
        print(f'  - {sni} -> {appTypeToString(app)}')

    print(f'\nOutput written to: {argv[2]}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

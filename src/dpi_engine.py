import os
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), 'include')) if '__file__' in globals() else None
from connection_tracker import GlobalConnectionTable
from dpi_types import *
from fast_path import FPManager
from load_balancer import LBManager
from packet_parser import PacketParser, ParsedPacket
from pcap_reader import PcapReader, RawPacket, PcapPacketHeader
from rule_manager import RuleManager
from thread_safe_queue import ThreadSafeQueue


class Config:
    def __init__(self):
        self.num_load_balancers = 2
        self.fps_per_lb = 2
        self.queue_size = 10000
        self.rules_file = ''
        self.verbose = False


class DPIEngine:
    Config = Config

    # ============================================================================
    # DPIEngine Implementation
    # ============================================================================
    def __init__(self, config):
        self.config_ = config
        self.rule_manager_ = None
        self.global_conn_table_ = None
        self.fp_manager_ = None
        self.lb_manager_ = None
        self.output_queue_ = ThreadSafeQueue(self.config_.queue_size)
        self.output_file_ = None
        self.output_mutex_ = threading.Lock()
        self.stats_ = DPIStats()
        self.running_ = False
        self.processing_complete_ = False
        self.reader_thread_ = None
        self.output_thread_ = None

        print('\nDPI ENGINE v1.0\nDeep Packet Inspection System')
        print(f'Configuration: Load Balancers={config.num_load_balancers} FPs per LB={config.fps_per_lb} Total FP threads={config.num_load_balancers * config.fps_per_lb}')

    def initialize(self):
        # Create rule manager
        self.rule_manager_ = RuleManager()

        # Load rules if specified
        if self.config_.rules_file:
            self.rule_manager_.loadRules(self.config_.rules_file)

        # Create FP manager (creates FP threads and their queues)
        self.fp_manager_ = FPManager(self.config_.num_load_balancers * self.config_.fps_per_lb, self.rule_manager_, self.handleOutput, self.config_.queue_size)

        # Create LB manager (creates LB threads, connects to FP queues)
        self.lb_manager_ = LBManager(self.config_.num_load_balancers, self.config_.fps_per_lb, self.fp_manager_.getQueuePtrs(), self.config_.queue_size)

        # Create global connection table
        self.global_conn_table_ = GlobalConnectionTable(self.config_.num_load_balancers * self.config_.fps_per_lb)
        for i in range(self.config_.num_load_balancers * self.config_.fps_per_lb):
            self.global_conn_table_.registerTracker(i, self.fp_manager_.getFP(i).getConnectionTracker())

        print('[DPIEngine] Initialized successfully')
        return True

    def start(self):
        if self.running_:
            return
        self.running_ = True
        self.processing_complete_ = False

        # Start output thread
        self.output_thread_ = threading.Thread(target=self.outputThreadFunc)
        self.output_thread_.start()

        # Start FP threads
        self.fp_manager_.startAll()

        # Start LB threads
        self.lb_manager_.startAll()
        print('[DPIEngine] All threads started')

    def stop(self):
        if not self.running_:
            return
        self.running_ = False

        # Stop LB threads first (they feed FPs)
        if self.lb_manager_:
            self.lb_manager_.stopAll()

        # Stop FP threads
        if self.fp_manager_:
            self.fp_manager_.stopAll()

        # Stop output thread
        self.output_queue_.shutdown()
        if self.output_thread_:
            self.output_thread_.join()
        print('[DPIEngine] All threads stopped')

    def waitForCompletion(self):
        # Wait for reader to finish
        if self.reader_thread_:
            self.reader_thread_.join()

        # Wait a bit for queues to drain
        time.sleep(0.5)

        # Signal completion
        self.processing_complete_ = True

    def processFile(self, input_file, output_file):
        print(f'\n[DPIEngine] Processing: {input_file}\n[DPIEngine] Output to:  {output_file}\n')

        # Initialize if not already done
        if not self.rule_manager_ and not self.initialize():
            return False

        # Open output file
        try:
            self.output_file_ = open(output_file, 'wb')
        except OSError:
            print('[DPIEngine] Error: Cannot open output file', file=sys.stderr)
            return False

        # Start processing threads
        self.start()

        # Start reader thread
        self.reader_thread_ = threading.Thread(target=self.readerThreadFunc, args=(input_file,))
        self.reader_thread_.start()

        # Wait for completion
        self.waitForCompletion()

        # Give some time for final packets to process
        time.sleep(0.2)

        # Stop all threads
        self.stop()

        # Close output file
        self.output_file_.close()

        # Print final report
        print(self.generateReport())
        print(self.fp_manager_.generateClassificationReport())
        return True

    def readerThreadFunc(self, input_file):
        reader = PcapReader()
        if not reader.open(input_file):
            print('[Reader] Error: Cannot open input file', file=sys.stderr)
            return

        # Write PCAP header to output
        self.writeOutputHeader(reader.getGlobalHeader())
        raw = RawPacket()
        parsed = ParsedPacket()
        packet_id = 0
        print('[Reader] Starting packet processing...')

        while reader.readNextPacket(raw):
            # Parse the packet
            if not PacketParser.parse(raw, parsed):
                continue  # Skip unparseable packets

            # Only process IP packets with TCP/UDP
            if not parsed.has_ip or (not parsed.has_tcp and not parsed.has_udp):
                continue

            # Create packet job
            job = self.createPacketJob(raw, parsed, packet_id)

            # Update global stats
            packet_id += 1
            self.stats_.total_packets.increment()
            self.stats_.total_bytes.increment(len(raw.data))
            self.stats_.tcp_packets.increment() if parsed.has_tcp else self.stats_.udp_packets.increment()

            # Send to appropriate LB based on hash
            self.lb_manager_.getLBForPacket(job.tuple).getInputQueue().push(job)

        print(f'[Reader] Finished reading {packet_id} packets')
        reader.close()

    def createPacketJob(self, raw, parsed, packet_id):
        # Set five-tuple - parse IP addresses from string back to uint32
        def parseIP(ip):
            r = 0
            octet = 0
            shift = 0
            for c in ip:
                if c == '.':
                    r |= octet << shift
                    shift += 8
                    octet = 0
                elif '0' <= c <= '9':
                    octet = octet * 10 + ord(c) - 48
            return r | (octet << shift)

        job = PacketJob(packet_id=packet_id, ts_sec=raw.header.ts_sec, ts_usec=raw.header.ts_usec, data=raw.data, tcp_flags=parsed.tcp_flags)
        job.tuple = FiveTuple(parseIP(parsed.src_ip), parseIP(parsed.dest_ip), parsed.src_port, parsed.dest_port, parsed.protocol)
        job.eth_offset = 0
        job.ip_offset = 14  # Ethernet header is 14 bytes

        if len(job.data) > 14:
            # IP header length
            ihl = job.data[14] & 15
            job.transport_offset = 14 + ihl * 4

            # TCP flags
            if parsed.has_tcp and len(job.data) > job.transport_offset + 12:
                # Calculate offsets
                job.payload_offset = job.transport_offset + (((job.data[job.transport_offset + 12] >> 4) & 15) * 4)
            elif parsed.has_udp:
                job.payload_offset = job.transport_offset + 8  # UDP header is 8 bytes

            if job.payload_offset < len(job.data):
                job.payload_length = len(job.data) - job.payload_offset
                # Copy packet data
                job.payload_data = job.data[job.payload_offset:]

        return job

    def outputThreadFunc(self):
        while self.running_ or not self.output_queue_.empty():
            job = self.output_queue_.popWithTimeout(100)
            if job:
                self.writeOutputPacket(job)

    def handleOutput(self, job, action):
        if action == PacketAction.DROP:
            self.stats_.dropped_packets.increment()
            return
        self.stats_.forwarded_packets.increment()
        self.output_queue_.push(job)

    def writeOutputHeader(self, header):
        with self.output_mutex_:
            if not self.output_file_:
                return False
            self.output_file_.write(header.raw if header.raw else struct.pack('<IHHIIII', header.magic_number, header.version_major, header.version_minor, header.thiszone, header.sigfigs, header.snaplen, header.network))
            return True

    def writeOutputPacket(self, job):
        with self.output_mutex_:
            if not self.output_file_:
                return
            # Write packet header
            self.output_file_.write(struct.pack('<IIII', job.ts_sec, job.ts_usec, len(job.data), len(job.data)))
            self.output_file_.write(job.data)

    # ============================================================================
    # Rule Management API
    # ============================================================================
    def blockIP(self, ip):
        self.rule_manager_ and self.rule_manager_.blockIP(ip)

    def unblockIP(self, ip):
        self.rule_manager_ and self.rule_manager_.unblockIP(ip)

    def blockApp(self, app):
        if isinstance(app, str):
            for i in range(int(AppType.APP_COUNT)):
                if appTypeToString(AppType(i)) == app:
                    return self.blockApp(AppType(i))
            print(f'[DPIEngine] Unknown app: {app}', file=sys.stderr)
            return
        self.rule_manager_ and self.rule_manager_.blockApp(app)

    def unblockApp(self, app):
        self.rule_manager_ and self.rule_manager_.unblockApp(app)

    def blockDomain(self, d):
        self.rule_manager_ and self.rule_manager_.blockDomain(d)

    def unblockDomain(self, d):
        self.rule_manager_ and self.rule_manager_.unblockDomain(d)

    def loadRules(self, f):
        return self.rule_manager_.loadRules(f) if self.rule_manager_ else False

    def saveRules(self, f):
        return self.rule_manager_.saveRules(f) if self.rule_manager_ else False

    # ============================================================================
    # Reporting
    # ============================================================================
    def generateReport(self):
        out = [
            '',
            'DPI ENGINE STATISTICS',
            'PACKET STATISTICS',
            f'  Total Packets:      {self.stats_.total_packets.load():12d}',
            f'  Total Bytes:        {self.stats_.total_bytes.load():12d}',
            f'  TCP Packets:        {self.stats_.tcp_packets.load():12d}',
            f'  UDP Packets:        {self.stats_.udp_packets.load():12d}',
            'FILTERING STATISTICS',
            f'  Forwarded:          {self.stats_.forwarded_packets.load():12d}',
            f'  Dropped/Blocked:    {self.stats_.dropped_packets.load():12d}',
        ]
        if self.lb_manager_:
            s = self.lb_manager_.getAggregatedStats()
            out += ['LOAD BALANCER STATISTICS', f'  LB Received:        {s.total_received:12d}', f'  LB Dispatched:      {s.total_dispatched:12d}']
        if self.fp_manager_:
            s = self.fp_manager_.getAggregatedStats()
            out += [
                'FAST PATH STATISTICS',
                f'  FP Processed:       {s.total_processed:12d}',
                f'  FP Forwarded:       {s.total_forwarded:12d}',
                f'  FP Dropped:         {s.total_dropped:12d}',
                f'  Active Connections: {s.total_connections:12d}',
            ]
        if self.rule_manager_:
            s = self.rule_manager_.getStats()
            out += [
                'BLOCKING RULES',
                f'  Blocked IPs:        {s.blocked_ips:12d}',
                f'  Blocked Apps:       {s.blocked_apps:12d}',
                f'  Blocked Domains:    {s.blocked_domains:12d}',
                f'  Blocked Ports:      {s.blocked_ports:12d}',
            ]
        return '\n'.join(out) + '\n'

    def generateClassificationReport(self):
        return self.fp_manager_.generateClassificationReport() if self.fp_manager_ else ''

    def getStats(self):
        return self.stats_

    def printStatus(self):
        print(f'Packets: {self.stats_.total_packets.load()} | Forwarded: {self.stats_.forwarded_packets.load()} | Dropped: {self.stats_.dropped_packets.load()}')

    def getRuleManager(self):
        return self.rule_manager_

    def getConfig(self):
        return self.config_

    def isRunning(self):
        return self.running_

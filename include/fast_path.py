from dataclasses import dataclass
import threading
from thread_safe_queue import ThreadSafeQueue
from connection_tracker import ConnectionTracker
from rule_manager import BlockReasonType
from sni_extractor import DNSExtractor, HTTPHostExtractor, SNIExtractor
from dpi_types import AppType, AtomicCounter, ConnectionState, PacketAction, appTypeToString, sniToAppType

# ============================================================================
# Fast Path Processor Thread
# ============================================================================
#
# Each FP thread is responsible for:
# 1. Receiving packets from its input queue (fed by LB)
# 2. Connection tracking (maintaining flow state)
# 3. Deep Packet Inspection (SNI extraction, protocol detection)
# 4. Rule matching (blocking decisions)
# 5. Forwarding or dropping packets
#
# FP threads are the workhorses of the DPI engine. They do the heavy lifting
# of actually inspecting packet contents and making decisions.
#
# ============================================================================
@dataclass
class FPStats: packets_processed:int=0; packets_forwarded:int=0; packets_dropped:int=0; connections_tracked:int=0; sni_extractions:int=0; classification_hits:int=0
class FastPathProcessor:
    def __init__(self,fp_id,rule_manager,output_callback,queue_size=10000): self.fp_id_=fp_id; self.input_queue_=ThreadSafeQueue(queue_size); self.conn_tracker_=ConnectionTracker(fp_id); self.rule_manager_=rule_manager; self.output_callback_=output_callback; self.packets_processed_=AtomicCounter(); self.packets_forwarded_=AtomicCounter(); self.packets_dropped_=AtomicCounter(); self.sni_extractions_=AtomicCounter(); self.classification_hits_=AtomicCounter(); self.running_=False; self.thread_=None
    def start(self):
        if self.running_: return
        self.running_=True; self.thread_=threading.Thread(target=self.run); self.thread_.start(); print(f'[FP{self.fp_id_}] Started')
    def stop(self):
        if not self.running_: return
        self.running_=False; self.input_queue_.shutdown(); self.thread_.join(); print(f'[FP{self.fp_id_}] Stopped (processed {self.packets_processed_.load()} packets)')
    def getInputQueue(self): return self.input_queue_
    def getConnectionTracker(self): return self.conn_tracker_
    def getStats(self): return FPStats(self.packets_processed_.load(),self.packets_forwarded_.load(),self.packets_dropped_.load(),self.conn_tracker_.getActiveCount(),self.sni_extractions_.load(),self.classification_hits_.load())
    def getId(self): return self.fp_id_
    def isRunning(self): return self.running_
    def run(self):
        while self.running_:
            job=self.input_queue_.popWithTimeout(100)
            if job is None: self.conn_tracker_.cleanupStale(300); continue
            self.packets_processed_.increment(); action=self.processPacket(job)
            if self.output_callback_: self.output_callback_(job,action)
            self.packets_dropped_.increment() if action==PacketAction.DROP else self.packets_forwarded_.increment()
    def processPacket(self,job):
        conn=self.conn_tracker_.getOrCreateConnection(job.tuple)
        if not conn: return PacketAction.FORWARD
        self.conn_tracker_.updateConnection(conn,len(job.data),True)
        if job.tuple.protocol==6: self.updateTCPState(conn,job.tcp_flags)
        if conn.state==ConnectionState.BLOCKED: return PacketAction.DROP
        if conn.state!=ConnectionState.CLASSIFIED and job.payload_length>0: self.inspectPayload(job,conn)
        return self.checkRules(job,conn)
    def inspectPayload(self,job,conn):
        if job.payload_length==0 or job.payload_offset>=len(job.data): return
        payload=job.data[job.payload_offset:job.payload_offset+job.payload_length]
        if self.tryExtractSNI(job,conn) or self.tryExtractHTTPHost(job,conn): return
        if job.tuple.dst_port==53 or job.tuple.src_port==53:
            d=DNSExtractor.extractQuery(payload,job.payload_length)
            if d: self.conn_tracker_.classifyConnection(conn,AppType.DNS,d); return
        if job.tuple.dst_port==80: self.conn_tracker_.classifyConnection(conn,AppType.HTTP,'')
        elif job.tuple.dst_port==443: self.conn_tracker_.classifyConnection(conn,AppType.HTTPS,'')
    def tryExtractSNI(self,job,conn):
        if job.tuple.dst_port!=443 and job.payload_length<50: return False
        if job.payload_offset>=len(job.data) or job.payload_length==0: return False
        sni=SNIExtractor.extract(job.data[job.payload_offset:job.payload_offset+job.payload_length],job.payload_length)
        if sni:
            self.sni_extractions_.increment(); app=sniToAppType(sni); self.conn_tracker_.classifyConnection(conn,app,sni)
            if app not in (AppType.UNKNOWN,AppType.HTTPS): self.classification_hits_.increment()
            return True
        return False
    def tryExtractHTTPHost(self,job,conn):
        if job.tuple.dst_port!=80 or job.payload_offset>=len(job.data) or job.payload_length==0: return False
        host=HTTPHostExtractor.extract(job.data[job.payload_offset:job.payload_offset+job.payload_length],job.payload_length)
        if host:
            app=sniToAppType(host); self.conn_tracker_.classifyConnection(conn,app,host)
            if app not in (AppType.UNKNOWN,AppType.HTTP): self.classification_hits_.increment()
            return True
        return False
    def checkRules(self,job,conn):
        if not self.rule_manager_: return PacketAction.FORWARD
        br=self.rule_manager_.shouldBlock(job.tuple.src_ip,job.tuple.dst_port,conn.app_type,conn.sni)
        if br:
            label={BlockReasonType.IP:'IP',BlockReasonType.APP:'App',BlockReasonType.DOMAIN:'Domain',BlockReasonType.PORT:'Port'}[br.type]
            print(f'[FP{self.fp_id_}] BLOCKED packet: {label} {br.detail}'); self.conn_tracker_.blockConnection(conn); return PacketAction.DROP
        return PacketAction.FORWARD
    def updateTCPState(self,conn,flags):
        SYN=2; ACK=16; FIN=1; RST=4
        if flags&SYN: conn.syn_ack_seen=True if flags&ACK else False; conn.syn_seen=True if not(flags&ACK) else conn.syn_seen
        if conn.syn_seen and conn.syn_ack_seen and flags&ACK and conn.state==ConnectionState.NEW: conn.state=ConnectionState.ESTABLISHED
        if flags&FIN: conn.fin_seen=True
        if flags&RST: conn.state=ConnectionState.CLOSED
        if conn.fin_seen and flags&ACK: conn.state=ConnectionState.CLOSED

    # ============================================================================
    # FP Manager - Creates and manages multiple FP threads
    # ============================================================================
@dataclass
class FPAggregatedStats: total_processed:int=0; total_forwarded:int=0; total_dropped:int=0; total_connections:int=0
class FPManager:
    def __init__(self,num_fps,rule_manager,output_callback,queue_size=10000): self.fps_=[FastPathProcessor(i,rule_manager,output_callback,queue_size) for i in range(num_fps)]; print(f'[FPManager] Created {num_fps} fast path processors')
    def startAll(self): [fp.start() for fp in self.fps_]
    def stopAll(self): [fp.stop() for fp in self.fps_]
    def getFP(self,id): return self.fps_[id]
    def getFPQueue(self,id): return self.fps_[id].getInputQueue()
    def getQueuePtrs(self): return [fp.getInputQueue() for fp in self.fps_]
    def getNumFPs(self): return len(self.fps_)
    def getAggregatedStats(self):
        s=FPAggregatedStats()
        for fp in self.fps_:
            st=fp.getStats(); s.total_processed+=st.packets_processed; s.total_forwarded+=st.packets_forwarded; s.total_dropped+=st.packets_dropped; s.total_connections+=st.connections_tracked
        return s
    def generateClassificationReport(self):
        counts={}; classified=0; unknown=0
        for fp in self.fps_:
            def cb(c):
                nonlocal classified,unknown
                counts[c.app_type]=counts.get(c.app_type,0)+1; unknown += 1 if c.app_type==AppType.UNKNOWN else 0; classified += 0 if c.app_type==AppType.UNKNOWN else 1
            fp.getConnectionTracker().forEach(cb)
        total=classified+unknown; out=['','APPLICATION CLASSIFICATION REPORT',f'Total Connections:    {total:10d}',f'Classified:           {classified:10d} ({(100.0*classified/total if total else 0):.1f}%)',f'Unidentified:         {unknown:10d} ({(100.0*unknown/total if total else 0):.1f}%)','APPLICATION DISTRIBUTION']
        for app,c in sorted(counts.items(), key=lambda x:x[1], reverse=True): out.append(f'{appTypeToString(app):15} {c:8d} {(100.0*c/total if total else 0):5.1f}% {"#"*int((100.0*c/total if total else 0)/5):20}')
        return '\n'.join(out)+'\n'

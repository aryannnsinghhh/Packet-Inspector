from dataclasses import dataclass, field
import time, threading
from dpi_types import AppType, Connection, ConnectionState, FiveTuple, PacketAction, appTypeToString

# ============================================================================
# Connection Tracker - Maintains flow table for all active connections
# ============================================================================
#
# Each FP thread has its own ConnectionTracker instance (no sharing needed
# since connections are consistently hashed to the same FP).
#
# Features:
# - Track connection state (NEW -> ESTABLISHED -> CLASSIFIED -> CLOSED)
# - Store classification results (app type, SNI)
# - Maintain per-flow statistics
# - Timeout inactive connections
# ============================================================================
@dataclass
class TrackerStats: active_connections:int=0; total_connections_seen:int=0; classified_connections:int=0; blocked_connections:int=0
class ConnectionTracker:
    def __init__(self, fp_id, max_connections=100000): self.fp_id_=fp_id; self.max_connections_=max_connections; self.connections_={}; self.total_seen_=0; self.classified_count_=0; self.blocked_count_=0
    def getOrCreateConnection(self,tuple_):
        if tuple_ in self.connections_: return self.connections_[tuple_]
        if len(self.connections_)>=self.max_connections_: self.evictOldest()
        c=Connection(tuple=tuple_, state=ConnectionState.NEW); c.first_seen=c.last_seen=time.monotonic(); self.connections_[tuple_]=c; self.total_seen_+=1; return c
    def getConnection(self,tuple_): return self.connections_.get(tuple_) or self.connections_.get(tuple_.reverse())
    def updateConnection(self,conn,packet_size,is_outbound):
        if not conn: return
        conn.last_seen=time.monotonic()
        if is_outbound: conn.packets_out+=1; conn.bytes_out+=packet_size
        else: conn.packets_in+=1; conn.bytes_in+=packet_size
    def classifyConnection(self,conn,app,sni):
        if conn and conn.state!=ConnectionState.CLASSIFIED: conn.app_type=app; conn.sni=sni; conn.state=ConnectionState.CLASSIFIED; self.classified_count_+=1
    def blockConnection(self,conn):
        if conn: conn.state=ConnectionState.BLOCKED; conn.action=PacketAction.DROP; self.blocked_count_+=1
    def closeConnection(self,tuple_):
        if tuple_ in self.connections_: self.connections_[tuple_].state=ConnectionState.CLOSED
    def cleanupStale(self,timeout=300):
        now=time.monotonic(); removed=0
        for k in list(self.connections_.keys()):
            c=self.connections_[k]
            if now-c.last_seen>timeout or c.state==ConnectionState.CLOSED: del self.connections_[k]; removed+=1
        return removed
    def getAllConnections(self): return list(self.connections_.values())
    def getActiveCount(self): return len(self.connections_)
    def getStats(self): return TrackerStats(len(self.connections_),self.total_seen_,self.classified_count_,self.blocked_count_)
    def clear(self): self.connections_.clear()
    def forEach(self,callback):
        for c in list(self.connections_.values()): callback(c)
    def evictOldest(self):
        if self.connections_: del self.connections_[min(self.connections_, key=lambda k:self.connections_[k].last_seen)]

# ============================================================================
# Global Connection Table - Aggregates stats from all FP trackers
# ============================================================================
@dataclass
class GlobalStats: total_active_connections:int=0; total_connections_seen:int=0; app_distribution:dict=field(default_factory=dict); top_domains:list=field(default_factory=list)
class GlobalConnectionTable:
    def __init__(self,num_fps): self.trackers_=[None]*num_fps; self.mutex_=threading.RLock()
    def registerTracker(self,fp_id,tracker):
        with self.mutex_:
            if fp_id<len(self.trackers_): self.trackers_[fp_id]=tracker
    def getGlobalStats(self):
        st=GlobalStats(); dc={}
        for tr in self.trackers_:
            if not tr: continue
            ts=tr.getStats(); st.total_active_connections+=ts.active_connections; st.total_connections_seen+=ts.total_connections_seen
            def cb(c):
                st.app_distribution[c.app_type]=st.app_distribution.get(c.app_type,0)+1
                if c.sni: dc[c.sni]=dc.get(c.sni,0)+1
            tr.forEach(cb)
        st.top_domains=sorted(dc.items(), key=lambda x:x[1], reverse=True)[:20]; return st
    def generateReport(self):
        st=self.getGlobalStats(); total=sum(st.app_distribution.values()); out=['','CONNECTION STATISTICS REPORT',f'Active Connections: {st.total_active_connections}',f'Total Connections Seen: {st.total_connections_seen}','APPLICATION BREAKDOWN']
        for app,count in sorted(st.app_distribution.items(), key=lambda x:x[1], reverse=True): out.append(f'{appTypeToString(app):20} {count:10d} ({(100.0*count/total if total else 0):5.1f}%)')
        return '\n'.join(out)+'\n'

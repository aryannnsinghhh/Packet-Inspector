from dataclasses import dataclass, field
import threading
from thread_safe_queue import ThreadSafeQueue
from dpi_types import FiveTupleHash, AtomicCounter

# ============================================================================
# Load Balancer Thread
# ============================================================================
#
# Architecture:
#   Reader Thread -> LB Queues -> LB Threads -> FP Queues -> FP Threads
#
# Each LB thread:
# 1. Receives packets from its input queue (fed by reader)
# 2. Extracts five-tuple from packet
# 3. Hashes the tuple to determine target FP
# 4. Forwards packet to appropriate FP queue
#
# Load Balancing Strategy:
# - Consistent hashing ensures same flow always goes to same FP
# - This is critical for proper connection tracking and DPI
#
# Example with 2 LBs and 4 FPs:
#   LB0 handles FP0, FP1 (hash % 2 == 0 or 1)
#   LB1 handles FP2, FP3 (hash % 2 == 0 or 1, but offset by 2)
#
# ============================================================================
@dataclass
class LBStats: packets_received:int=0; packets_dispatched:int=0; per_fp_packets:list=field(default_factory=list)
class LoadBalancer:
    def __init__(self,lb_id,fp_queues,fp_start_id,queue_size=10000): self.lb_id_=lb_id; self.fp_start_id_=fp_start_id; self.num_fps_=len(fp_queues); self.input_queue_=ThreadSafeQueue(queue_size); self.fp_queues_=fp_queues; self.packets_received_=AtomicCounter(); self.packets_dispatched_=AtomicCounter(); self.per_fp_counts_=[0]*len(fp_queues); self.running_=False; self.thread_=None
    def start(self):
        if self.running_: return
        self.running_=True; self.thread_=threading.Thread(target=self.run); self.thread_.start(); print(f'[LB{self.lb_id_}] Started (serving FP{self.fp_start_id_}-FP{self.fp_start_id_+self.num_fps_-1})')
    def stop(self):
        if not self.running_: return
        self.running_=False; self.input_queue_.shutdown(); self.thread_.join(); print(f'[LB{self.lb_id_}] Stopped')
    def getInputQueue(self): return self.input_queue_
    def getStats(self): return LBStats(self.packets_received_.load(),self.packets_dispatched_.load(),list(self.per_fp_counts_))
    def getId(self): return self.lb_id_
    def isRunning(self): return self.running_
    def run(self):
        while self.running_:
            job=self.input_queue_.popWithTimeout(100)
            if job is None: continue
            self.packets_received_.increment(); idx=self.selectFP(job.tuple); self.fp_queues_[idx].push(job); self.packets_dispatched_.increment(); self.per_fp_counts_[idx]+=1
    def selectFP(self,tuple_): return FiveTupleHash()(tuple_)%self.num_fps_

# ============================================================================
# LB Manager - Creates and manages multiple LB threads
# ============================================================================
@dataclass
class LBAggregatedStats: total_received:int=0; total_dispatched:int=0
class LBManager:
    def __init__(self,num_lbs,fps_per_lb,fp_queues,queue_size=10000):
        self.lbs_=[]; self.fps_per_lb_=fps_per_lb
        for lb_id in range(num_lbs):
            start=lb_id*fps_per_lb; self.lbs_.append(LoadBalancer(lb_id,[fp_queues[start+i] for i in range(fps_per_lb)],start,queue_size))
        print(f'[LBManager] Created {num_lbs} load balancers, {fps_per_lb} FPs each')
    def startAll(self): [lb.start() for lb in self.lbs_]
    def stopAll(self): [lb.stop() for lb in self.lbs_]
    def getLBForPacket(self,tuple_): return self.lbs_[FiveTupleHash()(tuple_)%len(self.lbs_)]
    def getLB(self,id): return self.lbs_[id]
    def getNumLBs(self): return len(self.lbs_)
    def getAggregatedStats(self):
        s=LBAggregatedStats()
        for lb in self.lbs_:
            st=lb.getStats(); s.total_received+=st.packets_received; s.total_dispatched+=st.packets_dispatched
        return s

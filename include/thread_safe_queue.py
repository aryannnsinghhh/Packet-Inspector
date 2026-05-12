import queue, threading

# ============================================================================
# Thread-safe queue for passing packets between threads
# Used for: Reader -> LB -> FP communication
# ============================================================================
class ThreadSafeQueue:
    def __init__(self,max_size=10000): self.queue_=queue.Queue(maxsize=max_size); self.shutdown_=False; self.mutex_=threading.Lock()
    def push(self,item):
        while True:
            with self.mutex_:
                if self.shutdown_: return
            try: self.queue_.put(item,timeout=.1); return
            except queue.Full: pass
    def tryPush(self,item):
        with self.mutex_:
            if self.shutdown_: return False
        try: self.queue_.put_nowait(item); return True
        except queue.Full: return False
    def pop(self):
        while True:
            with self.mutex_: sd=self.shutdown_
            if sd and self.queue_.empty(): return None
            try: return self.queue_.get(timeout=.1)
            except queue.Empty: pass
    def popWithTimeout(self,timeout_ms):
        with self.mutex_: sd=self.shutdown_
        if sd and self.queue_.empty(): return None
        try: return self.queue_.get(timeout=timeout_ms/1000.0)
        except queue.Empty: return None
    def empty(self): return self.queue_.empty()
    def size(self): return self.queue_.qsize()
    def shutdown(self):
        with self.mutex_: self.shutdown_=True
    def isShutdown(self):
        with self.mutex_: return self.shutdown_

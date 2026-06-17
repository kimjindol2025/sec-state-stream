"""store — append-only 링버퍼 (capacity=10000). 외부 DB 불필요."""
import threading
from collections import deque

class RingBuffer:
    def __init__(self, cap=10000):
        self.cap = cap
        self.buf = deque(maxlen=cap)
        self.lock = threading.Lock()
        self.total_seen = 0   # 버퍼에서 밀려난 것 포함 누적

    def push(self, ev):
        with self.lock:
            self.buf.append(ev); self.total_seen += 1

    def tail(self, n=100):
        with self.lock:
            return list(self.buf)[-n:]

    def since(self, ts):
        with self.lock:
            return [e for e in self.buf if e.get("ts", 0) >= ts]

    def __len__(self):
        with self.lock:
            return len(self.buf)

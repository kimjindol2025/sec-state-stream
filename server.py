#!/usr/bin/env python3
"""
server — sec-state-stream 통합 진입점 (Day 1 살아있는 뼈대).
collector(inotify thread) → store(링버퍼) → state(계산) → explain(사람말) → HTTP.
한 프로세스. 외부 의존 0.

실행:  python3 server.py [감시경로] [포트]   (기본 /tmp 40312)
API:   GET /events  /state  /explain  /health
검증:  python3 server.py --test
"""
import json, threading, sys, os, time
from http.server import HTTPServer, BaseHTTPRequestHandler
import collector, store as store_mod, state as state_mod, explain as explain_mod

STORE = store_mod.RingBuffer(10000)
WATCH = "/tmp"
PORT = 40312

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _j(self, obj):
        b = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path == "/events":
            self._j({"events": STORE.tail(100), "buffered": len(STORE), "total_seen": STORE.total_seen})
        elif self.path == "/state":
            self._j(state_mod.compute(STORE))
        elif self.path == "/explain":
            self._j({"lines": explain_mod.explain(state_mod.compute(STORE))})
        elif self.path == "/health":
            self._j({"status": "ok", "watching": WATCH, "buffered": len(STORE), "total_seen": STORE.total_seen})
        else:
            self.send_response(404); self.end_headers()

def start_collector(path):
    threading.Thread(target=collector.watch, args=(path, STORE.push), daemon=True).start()

def main():
    global WATCH
    start_collector(WATCH)
    print(f"# sec-state-stream :{PORT} watching {WATCH} (Evidence→Store→State→Explain)", flush=True)
    HTTPServer(("127.0.0.1", PORT), H).serve_forever()

# ── 자체 검증: collector→store→state→explain 전 파이프라인 ──
def selftest():
    d = "/tmp/sec_state_pipe"; os.makedirs(d, exist_ok=True)
    start_collector(d); time.sleep(0.4)
    for i in range(5):
        f = os.path.join(d, f"f{i}.tmp")
        open(f, "w").write("x")          # CREATE+MODIFY
        open(f, "a").write("y")          # MODIFY
    for i in range(3):
        os.remove(os.path.join(d, f"f{i}.tmp"))  # DELETE
    time.sleep(0.6)
    st = state_mod.compute(STORE)
    lines = explain_mod.explain(st)
    print("STATE:", json.dumps(st, ensure_ascii=False))
    print("EXPLAIN:"); [print("  -", l) for l in lines]
    ok = (STORE.total_seen >= 8 and st["files_created"] >= 5 and st["files_deleted"] >= 3)
    print(f"\n{'✅ PASS' if ok else '❌ FAIL'} — collector→store→state→explain 전 파이프 동작 ({STORE.total_seen} 이벤트)")
    return ok

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--test":
        sys.exit(0 if selftest() else 1)
    if len(sys.argv) > 1: WATCH = sys.argv[1]
    if len(sys.argv) > 2: PORT = int(sys.argv[2])
    main()

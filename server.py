#!/usr/bin/env python3
"""
server — sec-state-stream 통합 진입점 (Day 2).
collector(inotify 파일축 + procfs 프로세스축) → store(링버퍼) → state(계산)
 → rules(판정) → explain(사람말) → HTTP + Web UI.
한 프로세스. 외부 의존 0 (표준 라이브러리만).

실행:  python3 server.py [감시경로 ...] [--port N]   (기본 /tmp, :40312)
API:   GET /  (대시보드)  /events  /state  /rules  /explain  /health
검증:  python3 server.py --test
"""
import json, threading, sys, os, time
from http.server import HTTPServer, BaseHTTPRequestHandler
import collector, store as store_mod, state as state_mod, explain as explain_mod, rules as rules_mod

STORE = store_mod.RingBuffer(10000)
WATCH = ["/tmp"]
PORT = 40312

DASHBOARD = """<!doctype html><html lang=ko><meta charset=utf-8>
<title>sec-state-stream</title>
<meta name=viewport content="width=device-width,initial-scale=1">
<style>
 body{font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;margin:0;background:#0d1117;color:#c9d1d9}
 header{padding:16px 20px;background:#161b22;border-bottom:1px solid #30363d}
 h1{margin:0;font-size:17px} .sub{color:#8b949e;font-size:12px;margin-top:4px}
 .wrap{padding:16px 20px;max-width:880px}
 .lvl{display:inline-block;padding:3px 12px;border-radius:12px;font-weight:600;font-size:13px}
 .NORMAL{background:#1a3a1a;color:#7ee787} .WARNING{background:#3a2f1a;color:#e3b341}
 .CRITICAL{background:#3a1a1a;color:#ff7b72}
 .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:8px;margin:14px 0}
 .card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:10px 12px}
 .card .n{font-size:22px;font-weight:700} .card .l{color:#8b949e;font-size:12px}
 .sec{margin-top:18px} .sec h2{font-size:13px;color:#8b949e;text-transform:uppercase;letter-spacing:.5px;margin:0 0 8px}
 .alert{border-left:3px solid;padding:7px 10px;margin:6px 0;border-radius:0 6px 6px 0;background:#161b22}
 .alert.INFO{border-color:#58a6ff} .alert.WARN{border-color:#e3b341} .alert.CRIT{border-color:#ff7b72}
 .alert .r{font-weight:600;font-size:12px;opacity:.8}
 .line{padding:3px 0;color:#adbac7} .none{color:#6e7681}
 table{width:100%;border-collapse:collapse;font-size:12px} td,th{text-align:left;padding:4px 8px;border-bottom:1px solid #21262d}
 .t-FILE_CREATE{color:#7ee787} .t-FILE_MODIFY{color:#e3b341} .t-FILE_DELETE{color:#ff7b72}
 .t-PROC_START{color:#58a6ff} .t-PROC_EXIT{color:#8b949e} .p{color:#6e7681;font-family:monospace}
</style>
<header><h1>🛡️ sec-state-stream</h1><div class=sub id=sub>Security State Memory — 판정을 저장하지 않고 매번 계산</div></header>
<div class=wrap>
 <div>상태: <span id=lvl class="lvl NORMAL">…</span> <span id=meta class=p></span></div>
 <div class=grid id=counts></div>
 <div class=sec><h2>판정 (rules)</h2><div id=alerts></div></div>
 <div class=sec><h2>설명</h2><div id=explain></div></div>
 <div class=sec><h2>최근 이벤트</h2><table><thead><tr><th>시각</th><th>유형</th><th>경로 / 프로세스</th><th>pid</th></tr></thead><tbody id=events></tbody></table></div>
</div>
<script>
const $=id=>document.getElementById(id);
const CN={files_created:"생성",files_modified:"수정",files_deleted:"삭제",proc_started:"프로세스↑",proc_exited:"프로세스↓"};
async function tick(){
 try{
  const [st,al,ex,ev]=await Promise.all(["/state","/rules","/explain","/events"].map(u=>fetch(u).then(r=>r.json())));
  $("lvl").textContent=st.level; $("lvl").className="lvl "+st.level;
  $("meta").textContent=`윈도우 ${st.window_sec}s · 버퍼 ${st.total_seen} 누적`;
  $("counts").innerHTML=Object.keys(CN).map(k=>`<div class=card><div class=n>${st[k]??0}</div><div class=l>${CN[k]}</div></div>`).join("");
  $("alerts").innerHTML=al.alerts.length?al.alerts.map(a=>`<div class="alert ${a.severity}"><span class=r>[${a.severity}] ${a.rule}</span><br>${a.message}</div>`).join(""):'<div class=none>발동된 룰 없음</div>';
  $("explain").innerHTML=ex.lines.map(l=>`<div class=line>${l}</div>`).join("");
  $("events").innerHTML=ev.events.slice(-30).reverse().map(e=>{const t=new Date(e.ts*1000).toLocaleTimeString();return `<tr><td class=p>${t}</td><td class="t-${e.type}">${e.type}</td><td class=p>${e.path||""}${e.sha256?" · "+e.sha256.slice(0,8):""}</td><td class=p>${e.pid??""}</td></tr>`}).join("");
 }catch(e){$("sub").textContent="연결 끊김: "+e}
}
tick(); setInterval(tick,2000);
</script>
</html>"""

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, body, ctype):
        b = body if isinstance(body, bytes) else body.encode()
        self.send_response(200); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def _j(self, obj):
        self._send(json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8")
    def do_GET(self):
        if self.path == "/" or self.path.startswith("/index"):
            self._send(DASHBOARD, "text/html; charset=utf-8")
        elif self.path == "/events":
            self._j({"events": STORE.tail(100), "buffered": len(STORE), "total_seen": STORE.total_seen})
        elif self.path == "/state":
            self._j(state_mod.compute(STORE))
        elif self.path == "/rules":
            st = state_mod.compute(STORE)
            self._j({"alerts": rules_mod.evaluate(STORE, st), "level": st["level"]})
        elif self.path == "/explain":
            st = state_mod.compute(STORE)
            lines = explain_mod.explain(st)
            for a in rules_mod.evaluate(STORE, st):
                lines.append(f"[{a['severity']}] {a['message']}")
            self._j({"lines": lines})
        elif self.path == "/health":
            # 능력을 정직하게 노출(fail-open 금지): 재귀 watch 여부·watch 실패·프로세스 축 한계
            watch_err = [e for e in STORE.tail(1000) if e.get("type") == "WATCH_ERROR"]
            cap = collector.proc_capabilities(1.0)
            self._j({"status": "ok", "watching": WATCH,
                     "buffered": len(STORE), "total_seen": STORE.total_seen,
                     "file_axis": {"recursive": True, "watch_errors": len(watch_err),
                                   "blind_paths": [e["path"] for e in watch_err][:20]},
                     "proc_axis": cap,
                     "known_blind_spots": (["short_lived_proc"] if cap["short_lived_blind"] else [])
                                          + (["unwatched_paths"] if watch_err else [])})
        else:
            self.send_response(404); self.end_headers()

def start_collectors(paths):
    threading.Thread(target=collector.watch_files, args=(paths, STORE.push), daemon=True).start()
    threading.Thread(target=collector.watch_procs, args=(STORE.push,), kwargs={"interval":1.0}, daemon=True).start()

def main():
    start_collectors(WATCH)
    print(f"# sec-state-stream :{PORT} watching {WATCH} + procfs  →  http://127.0.0.1:{PORT}/", flush=True)
    HTTPServer(("127.0.0.1", PORT), H).serve_forever()

# ── 자체 검증: collector(파일+procfs)→store→state→rules→explain 전 파이프 ──
def selftest():
    d = "/tmp/sec_state_pipe/Downloads"; os.makedirs(d, exist_ok=True)
    start_collectors([os.path.dirname(d), d]); time.sleep(0.4)
    for i in range(5):
        f = os.path.join(d, f"f{i}.tmp"); open(f, "w").write("x"); open(f, "a").write("y")
    open(os.path.join(d, "evil.sh"), "w").write("#!/bin/sh\n")   # 위험 확장자 in Downloads
    for i in range(25):
        g = os.path.join(d, f"d{i}.tmp"); open(g,"w").write("z"); os.remove(g)  # 대량 삭제
    import subprocess
    subprocess.Popen([sys.executable, "-c", "import time;time.sleep(0.5)"])  # PROC 축 (sleep 바이너리 미사용)
    time.sleep(1.4)
    st = state_mod.compute(STORE)
    alerts = rules_mod.evaluate(STORE, st)
    lines = explain_mod.explain(st)
    print("STATE:", json.dumps(st, ensure_ascii=False))
    print("RULES:"); [print("  -", f"[{a['severity']}] {a['rule']}: {a['message']}") for a in alerts]
    print("EXPLAIN:"); [print("  -", l) for l in lines]
    rule_ids = {a["rule"] for a in alerts}
    ok = (STORE.total_seen >= 30 and st["files_deleted"] >= 20
          and "mass_delete" in rule_ids and "risky_file_created" in rule_ids)
    print(f"\n{'✅ PASS' if ok else '❌ FAIL'} — collector(파일+proc)→store→state→rules→explain "
          f"({STORE.total_seen} 이벤트, 룰 {sorted(rule_ids)})")
    return ok

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--test":
        sys.exit(0 if selftest() else 1)
    argv = sys.argv[1:]
    paths = []
    i = 0
    while i < len(argv):
        if argv[i] == "--port":           # --port N (값은 경로 아님)
            PORT = int(argv[i+1]); i += 2
        elif argv[i].startswith("--"):
            i += 1
        else:
            paths.append(argv[i]); i += 1
    if paths: WATCH = paths
    main()

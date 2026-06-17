"""state — State = f(Evidence, now). 저장하지 않고 매번 계산 (no_stored_verdict)."""
import time

# 임계값 (단시간 대량 변화 = 의심 신호)
TH = {"files_modified": (100, 500), "files_deleted": (50, 200),
      "files_created": (100, 500), "proc_started": (100, 400)}

def compute(store, window=10):
    now = time.time()
    evs = store.since(now - window)
    c = {"files_created": 0, "files_modified": 0, "files_deleted": 0, "proc_started": 0, "proc_exited": 0}
    for e in evs:
        t = e.get("type", "")
        if   t == "FILE_CREATE": c["files_created"]  += 1
        elif t == "FILE_MODIFY": c["files_modified"] += 1
        elif t == "FILE_DELETE": c["files_deleted"]  += 1
        elif t == "PROC_START":  c["proc_started"]   += 1
        elif t == "PROC_EXIT":   c["proc_exited"]    += 1
    level = "NORMAL"
    for k, (warn, crit) in TH.items():
        v = c.get(k, 0)
        if v >= crit: level = "CRITICAL"
        elif v >= warn and level != "CRITICAL": level = "WARNING"
    return {"window_sec": window, "level": level,
            "events_in_window": len(evs), "total_seen": store.total_seen, **c}

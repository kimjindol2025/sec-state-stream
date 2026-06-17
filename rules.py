"""
rules — Rule = 의심 신호 판정. State(계산) + 최근 Evidence 위에서 평가한다.
판정은 저장하지 않는다(no_stored_verdict): evaluate() 는 매 호출 새로 계산.

각 룰: (id, severity, 조건, 사람말). severity ∈ INFO | WARN | CRIT.
임계값은 의도적으로 낮게(데모/단일 노드) — 운영 튜닝은 Day 3.
"""
import time, os

# 다운로드/임시 위치에 떨어지면 더 의심스러운 실행/스크립트 확장자
RISKY_EXT = (".sh", ".exe", ".bat", ".scr", ".js", ".vbs", ".ps1", ".elf", ".bin", ".cmd")
# 랜섬웨어가 흔히 남기는 확장자
RANSOM_EXT = (".locked", ".encrypted", ".enc", ".crypt", ".crypto")


def evaluate(store, state, window=10):
    """현재 state + 최근 window 초 이벤트로 룰 평가 → 경보 리스트."""
    now = time.time()
    evs = store.since(now - window)
    alerts = []

    def add(rid, sev, msg, **extra):
        alerts.append({"rule": rid, "severity": sev, "message": msg, **extra})

    # R1 — 단시간 대량 삭제 (랜섬웨어/와이프 신호)
    if state["files_deleted"] >= 20:
        add("mass_delete", "CRIT" if state["files_deleted"] >= 50 else "WARN",
            f"{window}초 동안 파일 {state['files_deleted']}건 삭제 — 대량 삭제 의심",
            count=state["files_deleted"])

    # R2 — 단시간 대량 수정
    if state["files_modified"] >= 50:
        add("mass_modify", "CRIT" if state["files_modified"] >= 200 else "WARN",
            f"{window}초 동안 파일 {state['files_modified']}건 수정 — 대량 변조 의심",
            count=state["files_modified"])

    # R3 — 위험 확장자 파일이 새로 생성됨 (특히 download/tmp 경로)
    risky = []
    for e in evs:
        if e["type"] != "FILE_CREATE":
            continue
        p = e.get("path", "")
        low = p.lower()
        if low.endswith(RISKY_EXT):
            risky.append(p)
    if risky:
        in_dl = [p for p in risky if "download" in p.lower() or "/tmp" in p.lower()]
        add("risky_file_created", "WARN" if in_dl else "INFO",
            f"실행/스크립트 파일 {len(risky)}건 생성"
            + (f" (다운로드/임시 {len(in_dl)}건)" if in_dl else ""),
            count=len(risky), samples=risky[:5])

    # R4 — 랜섬웨어 확장자 출현
    ransom = [e.get("path","") for e in evs
              if e["type"] in ("FILE_CREATE","FILE_MODIFY")
              and e.get("path","").lower().endswith(RANSOM_EXT)]
    if ransom:
        add("ransom_ext", "CRIT",
            f"암호화 의심 확장자 {len(ransom)}건 — 랜섬웨어 가능성",
            count=len(ransom), samples=ransom[:5])

    # R5 — 같은 SHA256 가 여러 위치에 빠르게 복제 (확산 신호)
    by_hash = {}
    for e in evs:
        d = e.get("sha256")
        if d:
            by_hash.setdefault(d, set()).add(e.get("path",""))
    for digest, paths in by_hash.items():
        if len(paths) >= 3:
            add("file_spread", "WARN",
                f"동일 내용 파일이 {len(paths)}곳에 복제됨 — 확산 의심",
                sha256=digest[:12], count=len(paths), samples=list(paths)[:5])

    # R6 — 프로세스 폭증
    if state["proc_started"] >= 30:
        add("proc_burst", "WARN" if state["proc_started"] < 100 else "CRIT",
            f"{window}초 동안 프로세스 {state['proc_started']}건 생성 — 폭증 의심",
            count=state["proc_started"])

    return alerts


# ── 자체 검증 ──
def selftest():
    import store as store_mod, state as state_mod
    s = store_mod.RingBuffer(1000)
    now = time.time()
    # 대량 삭제 + 다운로드 위험파일 + 동일해시 확산 시나리오 주입
    for i in range(25):
        s.push({"ts": now, "type": "FILE_DELETE", "path": f"/data/x{i}.txt", "pid": None})
    s.push({"ts": now, "type": "FILE_CREATE", "path": "/tmp/Downloads/evil.sh", "pid": None})
    for i in range(3):
        s.push({"ts": now, "type": "FILE_CREATE", "path": f"/a/b{i}/dup.dat",
                "pid": None, "sha256": "deadbeef"*8})
    st = state_mod.compute(s)
    alerts = evaluate(s, st)
    ids = {a["rule"] for a in alerts}
    for a in alerts:
        print(f"  [{a['severity']}] {a['rule']}: {a['message']}")
    ok = {"mass_delete", "risky_file_created", "file_spread"} <= ids
    print(f"\n{'✅ PASS' if ok else '❌ FAIL'} — 룰 {len(alerts)}건 발동 {sorted(ids)}")
    return ok

if __name__ == "__main__":
    import sys
    sys.exit(0 if selftest() else 1)

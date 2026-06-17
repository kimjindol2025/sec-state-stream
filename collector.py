#!/usr/bin/env python3
"""
sec-state-stream / collector — 실시간 이벤트 수집기 (Day 2)
================================================================
다른 노선: freelang-security-state(fx 폴링 diff: find+sha256 주기 스캔)와 달리,
커널 inotify로 파일 이벤트를 *실시간 스트림*으로 받는다.

왜 python인가 (2026-06-17 실측):
  - fx 에는 inotify 빌트인 없음 → shell_run(inotifywait) 필요
  - 이 노드 cgc(구버전)는 shell_run/file_read 미지원 → fx collector 빌드 불가
  - inotifywait 도구도 없음. 그러나 inotify 커널은 살아있음(inotify_init fd>=0).
  - => 이 노드에서 '실제로 도는' 실시간 collector = libc ctypes inotify.
  ("있다≠돈다" 규율: fx로 적는 것보다, 이 노드에서 도는 것이 먼저.)

출력: 이벤트 객체 {ts, type, path, pid, [sha256], [comm]}
  type ∈ FILE_CREATE | FILE_MODIFY | FILE_DELETE | PROC_START | PROC_EXIT

Day 2 추가:
  - 멀티 경로 감시 (watch_files 가 리스트 받음 → 다운로드 등 여러 곳)
  - SHA256 enrich (CREATE/MODIFY 시 작은 파일 해시 — 같은 파일 재등장 추적용)
  - procfs 기반 PROC_START/PROC_EXIT + pid (inotify 는 pid 미제공)
"""
import ctypes, struct, os, time, json, sys, select, hashlib, threading

libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.inotify_init.restype = ctypes.c_int
libc.inotify_add_watch.restype = ctypes.c_int
libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]

IN_MODIFY=0x2; IN_CREATE=0x100; IN_DELETE=0x200; IN_MOVED_FROM=0x40; IN_MOVED_TO=0x80
_MAP = [(IN_CREATE,"FILE_CREATE"),(IN_MOVED_TO,"FILE_CREATE"),
        (IN_MODIFY,"FILE_MODIFY"),
        (IN_DELETE,"FILE_DELETE"),(IN_MOVED_FROM,"FILE_DELETE")]
_WATCH_MASK = IN_CREATE|IN_MODIFY|IN_DELETE|IN_MOVED_FROM|IN_MOVED_TO
_EVENT_HDR = "iIII"   # wd(int), mask(uint), cookie(uint), len(uint)

HASH_MAX_BYTES = 5 * 1024 * 1024   # 5MB 이하만 해시 (대용량은 비용↑·랜섬웨어는 대량 소형)

def sha256_of(path):
    """존재하고 작은 일반 파일이면 sha256 hex, 아니면 None."""
    try:
        if not os.path.isfile(path):
            return None
        if os.path.getsize(path) > HASH_MAX_BYTES:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except (OSError, PermissionError):
        return None


def watch_files(paths, on_event, stop_after=None, max_events=None, hash_files=True):
    """paths(문자열 또는 리스트) 를 실시간 감시. 각 이벤트마다 on_event(dict) 호출."""
    if isinstance(paths, str):
        paths = [paths]
    fd = libc.inotify_init()
    if fd < 0:
        raise OSError(ctypes.get_errno(), "inotify_init failed")
    wd2path = {}
    for p in paths:
        wd = libc.inotify_add_watch(fd, os.fsencode(p), _WATCH_MASK)
        if wd < 0:
            os.close(fd)
            raise OSError(ctypes.get_errno(), "inotify_add_watch failed: "+p)
        wd2path[wd] = p
    n = 0; start = time.time()
    try:
        while True:
            if stop_after and (time.time()-start) >= stop_after:
                break
            r,_,_ = select.select([fd], [], [], 0.5)
            if not r:
                continue
            buf = os.read(fd, 8192)
            i = 0
            while i < len(buf):
                _wd, mask, _ck, ln = struct.unpack_from(_EVENT_HDR, buf, i)
                i += struct.calcsize(_EVENT_HDR)
                name = buf[i:i+ln].split(b"\0",1)[0].decode("utf-8","replace") if ln else ""
                i += ln
                base = wd2path.get(_wd, "")
                for bit, typ in _MAP:
                    if mask & bit:
                        full = os.path.join(base, name) if name else base
                        ev = {"ts": round(time.time(),3), "type": typ,
                              "path": full, "pid": None}   # inotify는 pid 미제공
                        if hash_files and typ in ("FILE_CREATE","FILE_MODIFY"):
                            digest = sha256_of(full)
                            if digest:
                                ev["sha256"] = digest
                        on_event(ev); n += 1
                        break
                if max_events and n >= max_events:
                    return n
    finally:
        os.close(fd)
    return n

# 하위호환 별칭 (Day 1 server.py / selftest 가 collector.watch 호출)
watch = watch_files


def _proc_snapshot():
    """현재 /proc 의 pid → comm 매핑 스냅샷."""
    snap = {}
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                with open(f"/proc/{entry}/comm") as f:
                    snap[entry] = f.read().strip()
            except (OSError, PermissionError):
                snap[entry] = "?"
    except OSError:
        pass
    return snap


def watch_procs(on_event, interval=1.0, stop_after=None, max_events=None):
    """procfs 폴링으로 프로세스 생성/종료 감시 → PROC_START / PROC_EXIT (+pid).
    inotify 가 pid 를 주지 않으므로 프로세스 축은 procfs 로 별도 관측."""
    prev = _proc_snapshot()
    n = 0; start = time.time()
    while True:
        if stop_after and (time.time()-start) >= stop_after:
            break
        time.sleep(interval)
        cur = _proc_snapshot()
        for pid in cur.keys() - prev.keys():
            on_event({"ts": round(time.time(),3), "type": "PROC_START",
                      "path": cur[pid], "pid": int(pid), "comm": cur[pid]}); n += 1
        for pid in prev.keys() - cur.keys():
            on_event({"ts": round(time.time(),3), "type": "PROC_EXIT",
                      "path": prev[pid], "pid": int(pid), "comm": prev[pid]}); n += 1
        prev = cur
        if max_events and n >= max_events:
            break
    return n


# ── 자체 검증: 파일축(inotify) + 프로세스축(procfs) 둘 다 잡히나 ──
def selftest():
    d = "/tmp/sec_state_test"; os.makedirs(d, exist_ok=True)
    got = []
    tf = threading.Thread(target=watch_files, args=(d, got.append), kwargs={"stop_after":3.0})
    tp = threading.Thread(target=watch_procs, args=(got.append,), kwargs={"interval":0.3,"stop_after":3.0})
    tf.start(); tp.start(); time.sleep(0.4)
    f = os.path.join(d, "evil.sh")
    open(f,"w").write("#!/bin/sh\n")     # CREATE (+MODIFY) → sha256 enrich
    open(f,"a").write("rm -rf /\n")      # MODIFY
    os.remove(f)                          # DELETE
    import subprocess                      # 단명 자식 프로세스 → PROC_START/EXIT (sleep 바이너리 미사용)
    subprocess.Popen([sys.executable, "-c", "import time;time.sleep(0.5)"])
    tf.join(); tp.join()
    types = [e["type"] for e in got]
    print(json.dumps(got, ensure_ascii=False, indent=2))
    file_ok = "FILE_CREATE" in types and "FILE_MODIFY" in types and "FILE_DELETE" in types
    proc_ok = "PROC_START" in types  # 종료는 타이밍상 다음 틱일 수 있음
    sha_ok  = any(e.get("sha256") for e in got)
    print(f"\n파일축: {'✅' if file_ok else '❌'}  프로세스축: {'✅' if proc_ok else '❌'}  "
          f"SHA256: {'✅' if sha_ok else '❌'}  (총 {len(got)}건, 유형 {sorted(set(types))})")
    return file_ok and proc_ok and sha_ok

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--test":
        sys.exit(0 if selftest() else 1)
    paths = sys.argv[1:] if len(sys.argv) > 1 else ["/tmp"]
    print(f"# collector — watching {paths} + procfs (실시간, Ctrl+C 종료)", flush=True)
    threading.Thread(target=watch_procs, args=(lambda ev: print(json.dumps(ev, ensure_ascii=False), flush=True),),
                     daemon=True).start()
    watch_files(paths, lambda ev: print(json.dumps(ev, ensure_ascii=False), flush=True))

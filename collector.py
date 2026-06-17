#!/usr/bin/env python3
"""
sec-state-stream / collector — 실시간 inotify 이벤트 수집기
================================================================
다른 노선: freelang-security-state(fx 폴링 diff: find+sha256 주기 스캔)와 달리,
커널 inotify로 파일 이벤트를 *실시간 스트림*으로 받는다.

왜 python인가 (2026-06-17 실측):
  - fx 에는 inotify 빌트인 없음 → shell_run(inotifywait) 필요
  - 이 노드 cgc(구버전)는 shell_run/file_read 미지원 → fx collector 빌드 불가
  - inotifywait 도구도 없음. 그러나 inotify 커널은 살아있음(inotify_init fd>=0).
  - => 이 노드에서 '실제로 도는' 실시간 collector = libc ctypes inotify.
  ("있다≠돈다" 규율: fx로 적는 것보다, 이 노드에서 도는 것이 먼저.)

출력: 이벤트 객체 {ts, type, path, pid}  (사용자 명세)
  type ∈ FILE_CREATE | FILE_MODIFY | FILE_DELETE
"""
import ctypes, struct, os, time, json, sys, select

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

def watch(path, on_event, stop_after=None, max_events=None):
    """path 를 실시간 감시. 각 이벤트마다 on_event(dict) 호출."""
    fd = libc.inotify_init()
    if fd < 0:
        raise OSError(ctypes.get_errno(), "inotify_init failed")
    wd = libc.inotify_add_watch(fd, os.fsencode(path), _WATCH_MASK)
    if wd < 0:
        raise OSError(ctypes.get_errno(), "inotify_add_watch failed: "+path)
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
                for bit, typ in _MAP:
                    if mask & bit:
                        ev = {"ts": round(time.time(),3), "type": typ,
                              "path": os.path.join(path, name) if name else path,
                              "pid": None}   # inotify는 pid 미제공 → procfs 연동은 Day2
                        on_event(ev); n += 1
                        break
                if max_events and n >= max_events:
                    return n
    finally:
        os.close(fd)
    return n

# ── 자체 검증: 감시 시작 → 직접 파일 만들고/고치고/지우고 → 이벤트 잡히나 ──
def selftest():
    import threading
    d = "/tmp/sec_state_test"; os.makedirs(d, exist_ok=True)
    got = []
    t = threading.Thread(target=watch, args=(d, got.append), kwargs={"stop_after":3.0})
    t.start(); time.sleep(0.4)
    f = os.path.join(d, "evil.sh")
    open(f,"w").write("#!/bin/sh\n")     # CREATE (+MODIFY)
    open(f,"a").write("rm -rf /\n")      # MODIFY
    os.remove(f)                          # DELETE
    t.join()
    types = [e["type"] for e in got]
    print(json.dumps(got, ensure_ascii=False, indent=2))
    ok = "FILE_CREATE" in types and "FILE_MODIFY" in types and "FILE_DELETE" in types
    print(f"\n{'✅ PASS' if ok else '❌ FAIL'} — 잡은 이벤트 {len(got)}건, 유형 {sorted(set(types))}")
    return ok

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--test":
        sys.exit(0 if selftest() else 1)
    path = sys.argv[1] if len(sys.argv) > 1 else "/tmp"
    print(f"# sec-state-stream collector — watching {path} (inotify 실시간, Ctrl+C 종료)", flush=True)
    watch(path, lambda ev: print(json.dumps(ev, ensure_ascii=False), flush=True))

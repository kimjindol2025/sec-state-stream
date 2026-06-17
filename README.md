# sec-state-stream — 실시간 Security State Memory

> "백신처럼 생각하지 마라. 이건 **Security State Memory**다."
> 판정을 저장하지 않는다 — 관찰(Evidence)만 저장하고, 상태(State)는 매번 계산한다.

## 다른 노선
`freelang-security-state`(fx 폴링 diff: find+sha256 주기 스캔)와 **다른 노선**:
**커널 inotify 실시간 이벤트 스트림.** 폴링이 아니라 즉시.

왜 python인가 (2026-06-17 실측): fx엔 inotify 빌트인이 없고, 이 노드 cgc는 `shell_run`/`file_read` 미지원이라 fx collector가 빌드되지 않는다. 그러나 inotify 커널은 살아있다(`inotify_init` fd≥0). → 이 노드에서 *실제로 도는* 실시간 수집기는 libc ctypes inotify. ("있다≠돈다")

## 파이프라인 (Day 1 ✅)
```
collector.py  inotify 실시간 → 이벤트 객체 {ts,type,path,pid}
   ↓
store.py      append-only 링버퍼 (capacity=10000)
   ↓
state.py      State = f(Evidence, now). 10초 윈도우 카운트 → NORMAL/WARNING/CRITICAL (저장 안 함)
   ↓
explain.py    사람 말 ("최근 10초 동안 파일 수정 14건")
   ↓
server.py     HTTP: /events /state /explain /health
```

## 실행
```bash
python3 server.py [감시경로] [포트]    # 기본 /tmp 40312
# 검증:
python3 collector.py --test            # 파일 이벤트 수집
python3 server.py --test               # 전 파이프(collector→store→state→explain)
```

## 검증됨 (2026-06-17)
- collector: FILE_CREATE/MODIFY/DELETE 실시간 포착 (자체검증 PASS)
- 전 파이프: 25 이벤트 → state 계산 → explain 사람말 → HTTP API 응답

## 다음
- **Day 2**: SHA256 · 다운로드 디렉터리 감시 · 룰(`rules.py`) · Web UI · PROC 이벤트(procfs로 `pid` 채움)
- **Day 3**: YARA · ClamAV · 알람 · 격리(옵션)
- 성공 기준: 24시간 안 죽음 · 이벤트 수집 · 설명 · 알람

> 탐지 엔진(YARA/ClamAV/eBPF)은 **방문객**(교체 가능), State Memory는 **집주인**.

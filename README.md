# sec-state-stream — 실시간 Security State Memory

> "백신처럼 생각하지 마라. 이건 **Security State Memory**다."
> 판정을 저장하지 않는다 — 관찰(Evidence)만 저장하고, 상태(State)는 매번 계산한다.

## 다른 노선
`freelang-security-state`(fx 폴링 diff: find+sha256 주기 스캔)와 **다른 노선**:
**커널 inotify 실시간 이벤트 스트림.** 폴링이 아니라 즉시.

왜 python인가 (2026-06-17 실측): fx엔 inotify 빌트인이 없고, 이 노드 cgc는 `shell_run`/`file_read` 미지원이라 fx collector가 빌드되지 않는다. 그러나 inotify 커널은 살아있다(`inotify_init` fd≥0). → 이 노드에서 *실제로 도는* 실시간 수집기는 libc ctypes inotify. ("있다≠돈다")

## 파이프라인 (Day 1 ✅ / Day 2 ✅)
```
collector.py  파일축: inotify 실시간(멀티 경로) → {ts,type,path,pid,sha256}
              프로세스축: procfs 폴링 → PROC_START/EXIT (+pid, inotify는 pid 미제공)
   ↓
store.py      append-only 링버퍼 (capacity=10000)
   ↓
state.py      State = f(Evidence, now). 10초 윈도우 카운트 → NORMAL/WARNING/CRITICAL (저장 안 함)
   ↓
rules.py      Rule = 의심 신호 판정(매번 계산). mass_delete/mass_modify/
              risky_file_created/ransom_ext/file_spread/proc_burst
   ↓
explain.py    사람 말 ("최근 10초 동안 파일 수정 14건" + 룰 경보)
   ↓
server.py     HTTP: / (Web UI) /events /state /rules /explain /health
```

## 실행
```bash
python3 server.py [감시경로 ...] [--port N]    # 기본 /tmp :40312, 여러 경로 가능
# → 브라우저에서 http://127.0.0.1:40312/ (실시간 대시보드)
# 검증:
python3 collector.py --test            # 파일축 + 프로세스축 + SHA256
python3 rules.py                       # 룰 발동
python3 server.py --test               # 전 파이프(collector→store→state→rules→explain)
```

## 검증됨 (2026-06-17)
- **Day 1**: collector(FILE_CREATE/MODIFY/DELETE) → store → state → explain → HTTP 라이브
- **Day 2** (라이브, :40312):
  - 멀티 경로 감시 + 인자 파싱(`--port` 값이 경로로 새던 버그 수정)
  - SHA256 enrich: `payload.sh → d321df40…`
  - procfs PROC_START/EXIT + `pid`(예 `29924/python3`)
  - 룰: 대량 삭제 22건 → `mass_delete` WARN, 다운로드 `.sh` 생성 → `risky_file_created` WARN, 동일 SHA 확산 → `file_spread`
  - Web UI 대시보드(레벨/카운트/룰/설명/최근 이벤트, 2초 폴링)

## 다음
- **Day 3**: YARA · ClamAV · 알람(임계 초과 시 알림) · 격리(옵션)
- 성공 기준: 24시간 안 죽음 · 이벤트 수집 · 설명 · 알람

> 탐지 엔진(YARA/ClamAV/eBPF)은 **방문객**(교체 가능), State Memory는 **집주인**.

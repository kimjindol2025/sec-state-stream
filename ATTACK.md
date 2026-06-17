# ATTACK — C-1 / C-2 침투·수정 사이클

> 2026-06-17 · 대상: 본 레포 `collector.py` / `server.py`
> 규율(GOVERNANCE): claimed≠observed · 수정도 주장(재공격 통과 후 `[FIXED]`) · fail-open 금지 · 충돌은 재현으로만 닫음
> 상태 태그: `[HYPOTHESIS] [OBSERVED] [REPRODUCED] [FIXED] [OPEN]`

---

## C-2 · 비재귀 watch → 하위 트리 전량 실명  →  `[FIXED]`

**공격 가설 `[HYPOTHESIS]`:** `watch_files`가 인자 경로에만 `inotify_add_watch` → 하위 디렉토리/신규 디렉토리의 파일 이벤트를 못 본다. 공격자는 한 칸 하위에 쓰기만 하면 우회.

**재현 명령:**
```
python3 /tmp/repro_c1_c2.py     # collector.py 직접 import, 합성 공격
```

**재현 결과 `[REPRODUCED]` (수정 전 baseline):**
```
[C-2] 하위 deepdir/*.sh 10개 주입 → 포착 0/10  (대조군 루트직속 2/1)
```
→ 하위 트리 100% 실명 확인. 대조군(루트 직속)만 정상 포착.

**수정:**
- `_add_watch_tree(fd, root, ...)` — `os.walk(followlinks=False)`로 root + 전 하위 디렉토리에 watch 등록(symlink 미추종 = 탈출/루프 방지).
- 이벤트 루프에서 신규 디렉토리(`IN_ISDIR & (IN_CREATE|IN_MOVED_TO)`) → 그 트리에 **동적 watch 추가**.
- `_emit_existing()` — 새 watch 등록 *전* 이미 생긴 엔트리를 합성 `FILE_CREATE`로 보완(디렉토리 생성~watch 등록 사이 레이스 윈도우 메움; 유실보다 중복이 안전 = fail-safe).
- watch 등록 실패는 조용히 넘기지 않고 `WATCH_ERROR` 이벤트로 노출(fail-open 금지).

**재공격 `[FIXED]` (수정 후, 재공격 통과해야 승격 — 통과):**
```
[C-2a] 기존 2단계하위 *.sh 10개 → 포착 10/10  (대조군 루트직속 True)
[C-2b] 런타임 신규 디렉토리 *.sh 5개 → 포착 5/5 (동적 watch)
회귀: collector.py --test → 파일축✅ 프로세스축✅ SHA256✅
```

**잔존 위험 `[OPEN]`:**
- 디렉토리 폭발 시 `max_user_watches` 초과 가능 → 그때 `WATCH_ERROR`로 노출되지만 그 경로는 실명. (health의 `file_axis.watch_errors`로 가시화.)
- `_emit_existing` 합성 CREATE는 실제 inotify 이벤트와 중복될 수 있음(중복 > 유실 선택).

---

## C-1 · short-lived 프로세스 → 폴링 스냅샷 사이 유실  →  `[OPEN]` (환경 제약, 명시적 노출로 봉합)

**공격 가설 `[HYPOTHESIS]`:** `watch_procs(interval=1.0)`는 procfs 스냅샷 diff → 두 표본 *사이*에 생성·소멸한 프로세스(dropper·`curl|sh`·즉시종료)를 못 본다.

**재현 결과 `[REPRODUCED]`:**
```
[C-1] 즉시종료 프로세스 12개 주입 → PROC_START 포착 2/12  (대량 유실)
```

**권장 fix(커널 이벤트) 실측 `[OBSERVED]` — 이 노드에서 구조적 불가:**
```
python3 /tmp/nl_probe.py
→ AF_NETLINK socket FAIL: [Errno 13] Permission denied
```
→ PRoot가 `AF_NETLINK`(NETLINK_CONNECTOR / PROC_EVENTS)를 차단. eBPF도 동일하게 더 높은 권한 필요로 불가. **폴링 해상도 미만 생애의 프로세스는 이 환경에서 원천적으로 미관측.**

**봉합(fail-open 금지 = "못 본다"를 시스템이 안다):**
- `collector.proc_capabilities(interval)` — netlink 가능 여부를 probe하고 `short_lived_blind` / `netlink_error` / `note`를 보고.
- `/health`에 `proc_axis` + `known_blind_spots: ["short_lived_proc", ...]` 노출. 라이브 실측:
```json
"proc_axis": {"method":"procfs-poll","short_lived_blind":true,
              "netlink_error":"13:Permission denied",
              "note":"...폴링 해상도 1.0s 미만 생애의 프로세스는 미관측 [C-1 OPEN]"},
"known_blind_spots": ["short_lived_proc","unwatched_paths"]
```

**잔존 위험 `[OPEN]`:** short-lived 프로세스 탐지는 커널 이벤트 권한이 있는 호스트(비-PRoot)에서만 가능. 이 노드에선 **정직하게 미탐을 노출**하는 것이 최선 — "살아있는 척하는 장님"(false-health)을 거부.

---

## 부수 발견 (내 작업 범위 밖, 정직 기록)
`server.py --test`가 `risky_file_created` 룰 미발동으로 FAIL(`['file_spread','mass_delete']`만). **수정 전 원본 collector.py로도 동일 재현** → C-2 수정과 무관한 **기존 이슈**. 별도 조사 대상.

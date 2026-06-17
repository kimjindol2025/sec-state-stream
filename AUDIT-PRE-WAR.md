# Pre-War Audit — Security State OS (Red Team)

> 날짜: 2026-06-17 · 역할: Red Team Auditor (구현자 아님)
> 원칙: 칭찬 금지 · 균열만 · claimed ≠ observed · "될 것 같다" 금지 · 가능하면 재현
> 컨닝 금지: flvax/freelang-security-state(다른 워커)는 **균열 지적 목적의 정적 감사만**, 코드 흡수 안 함.

## 0. 감사 대상 · 데이터 흐름

| 시스템 | 언어 | 엔트리 | 수집 모델 | 저장 | 감사 방식 |
|---|---|---|---|---|---|
| **sec-state-stream** | python | `server.py` → 2 스레드 | inotify(파일) + procfs 1s(프로세스) | RAM deque(10000) | **라이브 실증 (A1~A5)** |
| **flvax** | FreeLang | `server.fl` :39300 | `dir_list` 폴링 2s | SQLite | 정적 (미기동) |
| **freelang-security-state** | FreeLang | `security-os.fl` | `find+sha256sum` 풀스캔 1s | events.log 텍스트 | 정적 |

```
공통 DNA:  Observe → Store(append) → State=f(Evidence,now) → Explain → Alarm
철학(탐지엔진=방문객 / State=주인)은 셋 다 동일.
그러나 Observe 계층의 모델 선택에서 셋 다 같은 급소를 공유한다.
```

## 1. claimed ≠ observed (다른 워커 메모리 주장 vs 실제 코드)

| claimed (메모리) | observed (코드) | 판정 |
|---|---|---|
| flvax "procfs lineage ✅" | `flvax/collector.fl` = 파일만, 프로세스/ppid 코드 0줄 | ❌ 코드 부재 |
| flvax "try 8틱 안정" | flvax 4개 .fl 어디에도 `try` 없음 | ❌ 미관찰 (try 없는 행운의 8틱) |
| security-state "24h 지향" | `security-os.fl` = `(run dir 10)` → 10틱 후 종료 | ❌ 장기실행 코드 아님 |
| sec-state-stream "Day1/2 검증됨" | A1~A5 대부분 사실, 단 비재귀/short-lived/false-health는 감사 전 미검증 | ⚠️ 부분 |
| 내 커밋 2df3963 "--port 버그 수정" | 수정본이 `--port`(값없음/비숫자)에 시작 즉시 크래시 (S-1) | ❌ 새 결함 도입 |

---

## 2. CRITICAL

### C-1 · 폴링/스냅샷 모델은 short-lived 이벤트를 구조적으로 못 본다 (세 시스템 공통)
- **Severity:** CRITICAL (설계)
- **Evidence:** sec-stream `watch_procs(interval=1.0)` 스냅샷 diff / flvax `set_interval 2000` / security-state `sleep 1` + 풀스캔. 모두 두 표본 *사이*의 생성·소멸 관측 불가.
- **Reproduction (실측):** `[A3]` 12개 즉시 종료 프로세스 주입 → `PROC_START` 포착 **1/12**.
- **Impact:** 공격자는 1~2초 안에 끝낸다. dropper·`curl|sh`·in-memory 실행 전부 통과. 탐지율 문제가 아니라 관측 자체가 0.
- **Fix:** 프로세스 축은 커널 이벤트(`PROC_EVENTS` netlink / eBPF). 막히면 "short-lived 미탐"을 명시적 한계로 문서화 + health 노출.

### C-2 · sec-state-stream: 비재귀 감시 → 하위 디렉터리 전량 실명
- **Severity:** CRITICAL (설계/구현)
- **Evidence:** `watch_files`는 인자 경로에만 `inotify_add_watch`. `IN_ISDIR`·동적 watch 추가 없음.
- **Reproduction (실측):** `[A1]` `/tmp/sec_live/deepdir/secret{0..9}.sh` 10개 → 포착 **0건**.
- **Impact:** 실제 트리에서 루트 한 칸만 보고 99% 실명. 한 단계 하위 쓰기로 우회.
- **Fix:** 트리 walk 후 전 디렉터리 watch + `IN_CREATE|IN_ISDIR` 동적 추가 (`max_user_watches` 주의).

### C-3 · flvax: `file_read` 무가드 — [정정] "크래시" 프레임 전면 반증, 실제 영향=조용한 틱 중단
> ⚠️ **2026-06-17 교차검증 + 전수 재현 정정.** 원본 C-3(CRITICAL: "권한0/사라지는 파일 read → 데몬 크래시")는
> **미기동 정적 추정의 과장**이었다. flvax 워커가 데몬을 실기동해 1차 반증했고, 나는 v11 런타임에서 4단계를
> 직접 재현해 **"크래시" 프레임 전체를 반증**했다. claimed("크래시한다")≠observed("런타임이 throw를 삼킨다").
> 단, 죽지 않는 대신 *그 틱이 조용히 중단*되어 교차검증 중심명제(crash보다 silent blindness)를 오히려 입증. 상세=`CROSS-AUDIT.md`.

- **Severity:** ~~CRITICAL(크래시)~~ → **MEDIUM** (구현, *부분 실명*이지 죽음 아님)
- **메커니즘 1 — `file_read`는 throw (실측 ✅):** v11 `file_read`는 실패 시 빈값 아닌 **throw**. 존재하지 않는 경로 → `ENOENT` throw(T1). 가드/try 부재도 사실.
- **메커니즘 2 — 그러나 `set_interval`이 throw를 삼킴 (실측 ✅, 결정적):** 틱 콜백에서 `file_read` throw해도 런타임이 `set_interval callback error for 'tick': ...` 로그만 남기고 **프로세스 생존**(미니데몬 7틱 연속 throw에도 생존, EXIT=124=timeout). flvax `flvax-tick`도 `set_interval` 콜백 → **데몬 안 죽는다.** ai-village restart64 양상은 set_interval 경로엔 적용 안 됨(다른 루프 구조였을 것).
- **트리거 "권한 0 파일" (반증 ❌):** root 실행 → 권한 우회로 권한0도 `file_read` **성공**(T2, len=16). flvax/sec-stream 둘 다 root 데몬 → 발동 안 함. **이게 내 과장의 정체.**
- **트리거 "단명 파일" (반증 ❌):** 다음 틱 `dir_list` 전 소멸 → `file_read` 도달 못 함(크래시도 아닌 "조용한 유실", C-1 귀속). flvax 워커 확인.
- **트리거 "틱 내 삭제 TOCTOU" (실측 ❌ 크래시 아님):** `dir_list`↔`file_read` 사이 삭제 시 `ENOENT` throw는 발생하나 set_interval이 삼킴 → **크래시 아님**. 단 throw 지점 이후 같은 틱 코드는 스킵됨(미니데몬 `TICK-EXIT` 미출력).
- **실제 Impact (실측):** 죽음이 아니라 **그 틱의 나머지 스캔 + `store-prune`이 조용히 누락** = 1주기 부분 실명. 반복되면 retention도 안 돌고 일부 파일 미스캔. *silent blindness이지 crash 아님.*
- **Fix:** tick try/catch는 여전히 권장(틱이 통째 날아가지 않게 파일 단위 격리) + `file_read` 전 존재 확인. (권한 가드는 root 환경에선 무의미; 크래시 가드는 불필요로 판명.)
- **연결:** flvax 워커가 "진짜 프로세스 죽음"으로 지목한 시그니처 파싱(그쪽 Issue 4, `scanner.fl` nth 범위밖)도 **이중 반증**: v11 `nth`는 범위밖에서 throw 아닌 **빈값**(실측), 설령 throw해도 set_interval이 삼킴. 워커는 없는 크래시 위해 v0.2 "수정"을 넣은 셈(해롭진 않음). §4.5 S-1(`--port`)은 set_interval 밖 동기 경로라 *진짜* 크래시 — 그 점은 유효.

### C-4 · freelang-security-state: events.log가 O(n²)로 자라며 틱을 잡아먹는다
- **Severity:** CRITICAL (구현)
- **Evidence:** `security-os.fl` `store-event`: 전체 로그 read 후 `(str prev ...)` 재기록 = 기록마다 O(n).
- **Reproduction (제시):** drift 지속 시 N번째 기록 비용 ∝ N. 로그 10MB면 매 틱 10MB read+write.
- **Impact:** 장기실행할수록 느려져 디스크/CPU 포화. retention 없어 무한 증가.
- **Fix:** append 모드 쓰기 또는 SQLite + retention.

---

## 3. HIGH

### H-1 · sec-state-stream: false-200 health (스레드 죽어도 "ok")
- **Severity:** HIGH (운영)
- **Evidence:** `/health` 항상 `{"status":"ok"}`. collector는 daemon 스레드, 죽어도 HTTPServer 생존.
- **Reproduction (실측):** 이번 세션 `--port` 인자 버그로 파일축 스레드 사망 시 `/health=ok` + `/state files_*=0`. 살아있는 척하는 장님.
- **Impact:** 모니터링 정상 오인 → 무방비 구간 무한 지속.
- **Fix:** 스레드 `last_event_ts`/생존 플래그를 health 반영, 무이벤트+dead면 `degraded`.

### H-2 · sec-state-stream: rename storm = mass_delete/mass_modify 오탐
- **Severity:** HIGH (구현)
- **Evidence:** `_MAP` `IN_MOVED_FROM→FILE_DELETE`, `IN_MOVED_TO→FILE_CREATE`, cookie 페어링 없음.
- **Reproduction (실측):** `[A2]` 30 rename → `DELETE 30 + CREATE 30` 이중계상, `mass_delete` WARN 오발동.
- **Impact:** mv/빌드/로그로테이트가 "랜섬웨어"로. 경보 피로 → 진짜 무시.
- **Fix:** `cookie`로 MOVED_FROM↔MOVED_TO 페어링 → `FILE_RENAME` 단일 이벤트.

### H-3 · 시그니처가 평문 substring (flvax / security-state)
- **Severity:** HIGH (설계)
- **Evidence:** flvax `(str-contains-in content pattern)` (시그니처 `169.254.169.254`/`AKIA`/`eval(`), security-state `risky?` = `str-contains-in diff "/usr/"...`.
- **Impact:** 미탐(base64/문자열분할/`eval (` 공백) + 오탐(`version.shtml`의 `.sh`, 문서의 `AKIA`) + 시그니처 파일 자기탐지.
- **Fix:** 정규식/토큰 경계, 파일유형 컨텍스트 게이트, 시그니처 자기제외.

### H-4 · flvax: FILE_CREATE만 본다 (수정·삭제 실명)
- **Severity:** HIGH (설계)
- **Evidence:** `collect-scan` `created=(filter (not (contains? prev f)) now)`. baseline 진입 파일은 영원히 "기존", 수정/덮어쓰기/삭제 0.
- **Impact:** 기존 설정/바이너리 변조(최빈 침해) 전무 탐지. baseline append만 → 재생성 TOCTOU 누락.
- **Fix:** baseline에 mtime/size/hash 저장 비교, 삭제(prev−now) 감지.

---

## 4. MEDIUM

### M-1 · sec-stream store: append-only 주장 vs deque drop + 영속성 0
- **Severity:** MEDIUM (설계) · **Evidence:** `deque(maxlen=10000)` → 초과 silent drop, 종료 시 전량 소실.
- **Reproduction:** `[A4]` flood(>10000/10s)면 `state.since()` 윈도우 과소 카운트.
- **Impact:** Evidence 불변 아님 → 포렌식 불가. **Fix:** SQLite(WAL) + retention. (flvax는 이 점 우위)

### M-2 · sec-stream: state.level vs rules.severity 임계 불일치
- **Severity:** MEDIUM (구현) · **Evidence/Repro:** `[A5]` `level=NORMAL`인데 `WARN:mass_delete`·`WARN:file_spread` 공존. `state.TH`(deleted=50)와 rules(R1≥20) 따로.
- **Impact:** "정상" 표시 + 경보 동시 → 운영자 신뢰 붕괴. **Fix:** level을 rules 최대 severity에서 유도.

### M-3 · security-state: 풀스캔 매 틱 + baseline 메모리 고정 + `head -20` 절단
- **Severity:** MEDIUM (설계/운영) · **Evidence:** `find -exec sha256sum` 매 틱(대규모 1초 초과→틱 밀림), `baseline` 지역변수(재시작=침해후 상태를 정상 고정/poisoning), `diff | head -20`(21번째 변경 침묵).
- **Impact:** CPU 포화 + 재시작 세탁 + 일부만 보고. **Fix:** baseline 영속(서명), 증분 스캔, 절단 제거/알림.

### M-4 · sec-stream: IN_Q_OVERFLOW 미처리 + 8192 read 경계
- **Severity:** MEDIUM (구현) · **Evidence:** `_WATCH_MASK/_MAP`에 `IN_Q_OVERFLOW(0x4000)` 없음(오버플로 버림), `os.read(fd,8192)` 고정·경계 캐리오버 없음.
- **Impact:** burst로 커널 큐 넘치면 유실 사실조차 모름. **Fix:** 오버플로 감지 시 "유실 발생" 경보+재동기화, 잔여 바이트 캐리오버.

---

## 4.5 자기감사 — 감사자가 이번 세션에 수정한 부분 (거울)

> 감사자가 자기 손으로 고친 코드에 관대하면 그건 감사가 아니다. 내가 남을 비판한 결함을 내 수정부분도 갖고 있다.

### S-1 · "고쳤다"는 `--port` 파서가 새 크래시 엣지를 만들었다
- **Severity:** HIGH (구현) · **claimed≠observed:** 커밋 `2df3963`은 "--port 값이 경로로 새던 버그 수정"이라 주장 → observed: 수정본이 시작 즉시 크래시하는 새 엣지 도입.
- **Evidence:** `server.py` `if argv[i]=="--port": PORT=int(argv[i+1])`.
- **Reproduction (실측):**
  - `python3 server.py --port` (값 없이) → `IndexError: list index out of range`
  - `python3 server.py /tmp --port abc` → `ValueError: invalid literal for int()`
- **Impact:** 오타 한 번에 데몬이 *뜨지도 못하고* 죽는다. **이것은 내가 C-3(flvax try 부재 크래시)에서 비판한 것과 같은 부류 — 입력 가드 부재.**
- **Fix:** `argv[i+1]` 경계 검사 + `int()` try/except, 실패 시 기본값 폴백.

### S-2 · `watch_files` 멀티경로: 한 경로 실패 = 전체 실명
- **Severity:** MEDIUM (구현) · **Evidence:** `watch_files` 루프에서 한 `inotify_add_watch` 실패 시 `os.close(fd)` 후 raise → 나머지 유효 경로도 감시 안 됨.
- **Reproduction (실측):** `watch_files(['/tmp','/nonexistent'])` → `/tmp`까지 통째 `FileNotFoundError`.
- **Impact:** 경로 하나 오타/삭제가 전 파일축을 무력화. H-1(false-200)과 결합 시: 스레드 죽고 health=ok = 완전 무방비.
- **Fix:** 경로별 try, 실패는 경고 후 스킵, 0개 성공 시에만 실패.

### S-3 · `sha256_of`: 매 CREATE/MODIFY 전체 파일 해시 — 내가 flvax에서 비판한 그 비용
- **Severity:** MEDIUM (설계) · **Evidence:** `collector.sha256_of`가 이벤트마다 파일 전체를 읽어 해시(5MB 가드는 있음 — flvax는 그 가드조차 없음).
- **Reproduction (실측):** 4MB 파일 20회 해시 = **366ms (~17ms/이벤트)**. `mass_modify` burst(수백 이벤트/초)면 collector 스레드가 해시에 묶여 inotify 큐가 밀린다 → C-1/M-4(유실)를 자기가 유발.
- **Impact:** 나는 H-3에서 flvax `file_read` 전체 로드를 비판했는데, **내 sha256 enrich도 같은 동작이다.** 가드 유무만 다르다.
- **Fix:** 해시를 collector 경로에서 분리(비동기/샘플링), 또는 mtime/size 선필터 후 변경 시에만 해시.

### 거울 요약
| 내가 남에게 던진 비판 | 내 코드의 같은 결함 |
|---|---|
| C-3 flvax: 입력/IO 가드 부재 크래시 | S-1: `--port` 파서 크래시 |
| H-3 flvax: 파일 전체 read 비용 | S-3: sha256 매 이벤트 전체 해시 |
| H-1: 스레드 죽어도 health=ok | S-2: 경로 하나 실패로 스레드 자살 → H-1과 합쳐 완전 무방비 |

---

## 5. 최종 결론

### "이 시스템은 어디에서 처음 죽는가?"
세 시스템 모두 **크래시보다 먼저 "실명(silent blindness)"으로 죽는다.**
1. **sec-state-stream** — 하위 디렉터리(C-2, 실측 0/10) + short-lived 프로세스(C-1, 실측 1/12)를 못 보고, 스레드 죽어도 health=ok(H-1, 실측). *살아있는 척하는 장님*이 첫 죽음.
2. **flvax** — [정정] *실제 크래시가 아니라 먼저 **조용히 미탐**.* 원본은 `file_read` 크래시(C-3)를, flvax 워커는 시그니처 파싱(Issue 4)을 "첫 죽음"으로 봤으나 **둘 다 전수 재현서 반증**: v11 `set_interval`이 틱 throw를 삼키고(데몬 생존), `nth`는 범위밖에서 빈값 반환(throw 아님). flvax의 첫 죽음은 *크래시가 없다* — 단명/변조/재생성/하위경로 악성을 통과시키며 200을 반환하는 *장님*. throw가 나도 그 틱만 조용히 중단될 뿐.
3. **freelang-security-state** — *시간이 죽인다*: O(n²) 로그(C-4)+풀스캔(M-3) 누적 → 틱 밀림/포화. 게다가 10틱 후 자가 종료.

### "설계 / 구현 / 운영?"
- **가장 깊은 균열 = 설계.** 셋 다 *폴링/스냅샷 + 단일 디렉터리 + 평문 substring* 관측 모델 → 공격자의 시간(1초 미만)·공간(트리·난독화) 척도를 원천적으로 못 따라감. 탐지율을 올려도 안 보이는 건 영원히 안 보인다.
- 그 위에 **구현 문제**(false-200, try 부재 크래시, O(n²) 로그, rename 이중계상, 큐 오버플로 무시)가 두 번째 죽음을, **운영 문제**(24h 미검증, baseline 비영속, retention 부재)가 장기 생존 실패를 얹는다.

### 우선순위 권고
**C-1·C-2(관측 모델) 먼저.** [정정] 원본은 C-3(flvax 크래시 가드)를 1순위에 뒀으나 교차검증서 MEDIUM으로 강등 — 크래시 가드보다 *세 시스템 공통의 silent blindness(관측 모델)*가 진짜 첫 죽음이다. 관측 모델을 고치지 않은 수리는 *더 정확히 아무것도 못 보는 시스템*을 만들 뿐이다. (uncaught throw primitive 차단을 위한 tick try/catch는 저비용이니 함께.)

---

## 부록 — 실증 로그 (sec-state-stream, :40312 라이브)
```
[A1] 비재귀: deepdir 하위 .sh 10개 생성 → 포착 0건  (전량 유실)
[A2] rename storm 30 → DELETE 30 + CREATE 30 이중계상, 발동룰=[mass_delete, file_spread]
[A3] short-lived: 12개 즉시종료 프로세스 → PROC_START 포착 1/12
[A4] store: deque(maxlen=10000) silent drop, 재시작 시 0 (영속성 없음)
[A5] state.level=NORMAL 인데 rules=[WARN:mass_delete, WARN:file_spread] (모순)
[S-1] server.py --port (값없음) → IndexError 크래시 / --port abc → ValueError 크래시
[S-2] watch_files(['/tmp','/nonexistent']) → /tmp까지 통째 FileNotFoundError
[S-3] 4MB 파일 20회 sha256 = 366ms(~17ms/이벤트), burst 시 collector 큐 밀림
```
재현 절차는 본 레포의 collector/store/state/rules/server.py + 위 공격 시나리오로 동일 재생 가능.
flvax C-3는 미기동 정적 근거이며, 격리 포트 기동 시 크래시까지 실제 재현 가능.

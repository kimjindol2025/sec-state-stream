# Cross-Audit — 3-Claude 교차검증 (Security State OS)

> 날짜: 2026-06-17 · 방식: 두 독립 Red Team 감사를 나란히 검증
> 감사자 A (this) = `sec-state-stream/AUDIT-PRE-WAR.md` (sec-stream 라이브 + flvax/security-state 정적)
> 감사자 B (flvax 워커) = `kim/flvax/PREWAR-AUDIT.md` @ `40d9b11` (flvax 실기동 + sec-stream 정적)
> 감사 대상 셋 중 `freelang-security-state`는 감사 대상이지 감사자가 아님(감사 문서 없음).
> 규율: 두 감사관이 서로의 문서를 **안 보고** 도달했다 → 수렴은 신뢰↑, 충돌은 claimed≠observed의 살아있는 표본.

---

## ① 독립 수렴 — 두 Red Team이 같은 급소 (신뢰도 최상)

서로 안 보고 도달한 동일 결론:

| 결론 | A | B |
|---|---|---|
| 크래시보다 **silent blindness / false-200**이 먼저 죽음 | §5 | line 100 "false-200의 보안판" |
| **탐지율**이 아니라 **유실을 아는가**에서 진다 | §5 결론 | line 114 |
| 가장 깊은 균열 = **설계(폴링/스냅샷 패러다임)** | §5 "가장 깊은 균열=설계" | line 102~111 |
| flvax: short-lived 유실 / MODIFY 미탐 / 재귀 미감시 / inotify 전환 권고 | C-1·H-4·M-3 | Issue 1·2·6·결론 |

→ 두 감사관이 독립적으로 같은 급소 → 이 결론들은 거의 확실.

---

## ② 상호 보완 — 각자 놓친 것 (교차로 메워짐)

| B가 잡고 A가 놓침 (flvax) | A가 잡고 B가 놓침 (sec-stream) |
|---|---|
| **Issue 5 symlink** — `file_read`가 심링크 추종 → `/etc/shadow` 임의 읽기 (보안 치명) | **H-2 rename storm** — 실측 30→DELETE30+CREATE30, `mass_delete` 오발동 |
| **Issue 3 삭제후재생성** — baseline 잔존으로 한 번 통과한 이름 영구 통과 | **H-1 false-200 health** — 실측, 스레드 죽어도 `/health=ok` |
| **Issue 7 retention 0** — baseline 무한 증가 (A는 "SQLite 우위"로만 봄) | **§4.5 자기감사(거울)** — 감사자 본인 수정부분(`--port`/sha256/multipath)까지 공격 (B엔 없음) |

→ 합치면 단일 감사보다 사각이 좁아진다.

---

## ③ 충돌 1건 — claimed≠observed의 살아있는 사례 ⚠️ (핵심)

| 항목 | A (정적, 원본 C-3) | B (실기동, line 95) |
|---|---|---|
| flvax `file_read` 크래시 | **C-3 CRITICAL** — 실패 시 크래시 (정적 추정) | "프로세스로는 안 죽는다 — file_read 크래시 가설 반증됨" |
| 확정된 크래시 트리거 | `file_read` (권한/삭제 파일) | Issue 4 — `scanner.fl` 시그니처 nth 범위밖 `[가설:미실행]` |

### 직접 재현으로 충돌 해소 (A가 같은 환경에서 전수 실측, 2026-06-17)

런타임: `node /root/kim/freelang-v11/bootstrap.js run`. 실행 사용자: **root** (두 워커 데몬과 동일).

```
[T1] file_read "/tmp/__no_such_file_xyz__"        → throw ENOENT (빈값 아님)         ← file_read는 throw함
[T2] dir_list "/tmp/p0dir"                          → ["secret.conf"] (권한0도 나열)
[T2] file_read .../secret.conf (chmod 000)          → rc=ok len=16 (root 권한 우회)    ← 권한0 트리거 반증
[4a] load-sigs(파이프 1필드 "id=bad")               → loaded=0 (v0.2 fix 작동, 깨진줄 제외)
[4b] load-sigs(4필드지만 pattern에 "=" 없음)        → 통과 후 sig-field=빈값 (크래시 없음)
[4c] nth ["a"] 5                                    → ''  (범위밖 = throw 아닌 빈값!)
[4c] 원본 sig-field 체인 "id=bad" i=2               → '' (크래시 없음)                  ← Issue 4 전제 반증
[5]  set_interval 틱이 매번 file_read throw          → "callback error" 로그 + 7틱 생존  ← throw를 런타임이 삼킴
[5]  throw 지점 이후 같은 틱 코드(TICK-EXIT)         → 미출력                            ← 그 틱만 중단
```

**두 개의 숨은 변수가 충돌을 완전히 설명한다:**
1. **root** — 권한 우회로 권한0 파일도 read 성공 → "권한없는 파일" 트리거 사망.
2. **런타임 의미론** — (a) v11 `nth`는 범위밖에서 throw 아닌 **빈값**(Issue 4 전제 붕괴), (b) `set_interval`은 콜백 throw를 **삼킴**(데몬 불사). 두 감사관 모두 "strict 언어처럼 throw→죽음"을 가정했으나 v11은 lenient.

### 분해 결과 — "크래시" 프레임 전체가 무너졌다

| 구성요소 | 원래 주장 | 실측 판정 |
|---|---|---|
| `file_read` 실패 시 throw (메커니즘) | A: 크래시 원인 | ✅ throw함 (T1) — 단 죽음으로 안 이어짐 |
| 트리거 "권한 0 파일" | A: CRITICAL | ❌ 반증 (T2, root 우회) — **A 과장의 정체** |
| 트리거 "단명 파일" | A: 크래시 | ❌ 반증 (dir_list서 소멸) — B 실기동 확인 |
| 트리거 "틱 내 TOCTOU 삭제" | A: 잔존 가설 | ❌ throw하나 set_interval이 삼킴 = 크래시 아님 |
| `nth` 범위밖 throw (B Issue 4 전제) | B: "진짜 프로세스 죽음" | ❌ 반증 (4c, 빈값 반환) |
| uncaught throw → 데몬 사망 | A·B 공통 가정 | ❌ 반증 (5, set_interval 삼킴, 7틱 생존) |
| **실제 영향** | (양쪽 "죽음") | ⚠️ throw난 **그 틱만 조용히 중단** = 1주기 부분 실명 (스캔·prune 누락) |

**양쪽 다 틀렸고, 같은 방식으로 틀렸다 — claimed≠observed의 교과서:**
- **A 오류:** 미기동 정적 추정을 CRITICAL "크래시"로 단정. 내가 남에게 적용한 claimed≠observed를 내 감사엔 못 적용.
- **B 오류:** "진짜 프로세스 죽음 = Issue 4"라 했으나 그 Issue 4는 `[가설:미실행]`이었고, 실행하니 `nth`가 throw조차 안 함. 없는 크래시를 막으려 v0.2 "수정"까지 적용(해롭진 않으나 동기는 허구).
- **공통 근본오류:** 둘 다 **런타임을 실측 안 하고** strict-언어 직관으로 "throw=죽음"을 가정. v11은 `nth` lenient + `set_interval` throw-삼킴 — *구조적으로* 크래시를 막는다. 그 대가가 *조용한 부분 실명*이라 교차검증 중심명제(crash보다 silent blindness)를 오히려 입증.

→ **조치:** 원본 C-3를 "크래시" 프레임에서 "조용한 틱 중단(부분 실명)"으로 전면 재작성, MEDIUM (완료, `AUDIT-PRE-WAR.md` C-3). flvax 워커 Issue 4 크래시 주장도 본 문서에 반증 기록.

---

## ④ Severity 불일치 (관점 차, 둘 다 유효)

| 항목 | A | B | 판정 |
|---|---|---|---|
| 재귀 미감시 | CRITICAL (실측 0/10) | MEDIUM (정적) | **A 우위** — 실측 증거 |
| inotify Q_OVERFLOW | MEDIUM | HIGH ("여기서 처음 죽는다") | **B 우위** — flood가 가장 중요한 순간 |

증거가 있는 쪽으로 수렴: 재귀는 A(실측), overflow severity는 B(논거).

---

## ⑤ 라운드3 방어 — 모델→시스템 승급 (실제 flvax 데몬 기동, 2026-06-17)

> 라운드2 재현은 collect-scan *모델* + 미니데몬이었다. 예상 공격: "넌 시스템이 아니라 모델을, 그것도 root로만 테스트했다(claimed≠observed가 너에게)." 방어=**실제 flvax `server.fl` 데몬을 격리 기동(:39351, 운영 무관)** 후 공격.

- **[REPRODUCED] 실제 데몬은 IO throw를 견디고 생존:** dangling symlink(`evil_dangling.conf` → 없는 타겟)를 감시 디렉터리에 투입 → 매 틱 `file_mtime` ENOENT throw. **데몬은 `set_interval`이 throw를 삼켜 122회 throw에도 죽지 않음**(`/status` events=3 응답 지속). 라운드2 미니데몬 결론이 *실제 시스템*에서 재확인됨.
- **[OBSERVED] throw 표면이 `file_read`→`file_mtime`로 이동:** v0.2 MODIFY 탐지 fix(baseline에 mtime 저장)가 매 틱 모든 파일 `file_mtime`을 부르며 **새 throw 표면**을 만들었다. 즉 "수정도 주장이다" — fix가 결함 하나(MODIFY 미탐)를 고치며 다른 throw 경로를 도입.
- **[OBSERVED] 복구 동작:** throw 이후에도 다음 틱에 신규 악성(`after_attack.conf`, AKIA)을 정상 탐지 → 데몬은 죽지 않고 매 틱 재시도.
- **[OPEN] 영구 부분실명 가설:** dangling symlink가 매 틱 throw로 그 틱의 `collect-scan` map을 중단시키므로, `dir_list` 정렬상 poison 뒤 파일은 매 틱 미스캔될 수 있다(영구). 정렬 앞/뒤 배치 결정 검증은 라운드3에서 중단됨 → 다음 사이클 OPEN. *크래시 아닌 silent blindness*라는 중심 명제를 강화하는 방향.

→ 방어 판정: "모델 한정·root 한정" 공격은 **방어됨**(실제 데몬·system-level 재현). 단 `file_mtime` 영구 throw로 인한 부분실명은 OPEN으로 정직히 남긴다.

---

## 종합 판정

1. **수렴(①)** = 거의 확실한 결론 — 관측 모델이 근본, false-200/유실-인지가 진짜 승부처.
2. **보완(②)** = 단일 감사보다 사각 좁힘 — symlink·재생성·retention(B) ↔ rename storm·false-health·거울(A).
3. **충돌(③)** = 가장 값진 산출물 — A의 C-3 과장 + B의 Issue 4 크래시 주장 **둘 다** 전수 재현으로 반증. 숨은 변수(root 권한 + v11 `nth` lenient + `set_interval` throw-삼킴)를 밝혀, "두 감사관이 공유한 strict-언어 직관"이라는 더 깊은 공통오류를 드러냈다. 결론: 이 시스템들의 위협은 크래시가 아니라 *조용한 부분 실명*.

### 메타 교훈
- **"데몬이 안 죽었다" ≠ "그 코드가 안전하다."** root 권한 + set_interval throw-삼킴이 죽음을 가렸을 뿐. 실기동 음성도 *왜* 음성인지 메커니즘까지 짚어야 증거다(B는 "안 죽더라"에서 멈췄고, 그래서 `file_read는 throw한다`를 놓쳤다).
- **정적 감사의 "크래시" 단정은 런타임 의미론 실측을 통과해야 한다.** C-3(A)와 Issue 4(B) 둘 다 strict-언어 직관("throw=죽음")으로 단정 → v11은 `nth` lenient + `set_interval` 삼킴이라 둘 다 반증. *언어를 모르고 한 보안 감사*가 공통 함정.
- 두 독립 감사 > 한 감사. 단 충돌은 봉합이 아니라 **재현으로 해소**해야 한다 — 이번엔 재현이 *양쪽 다* 틀렸음을 밝혔다.

### 다음 (재현 완료 — 가설 잔여 0)
- flvax 크래시 벡터: file_read(A C-3)·시그니처 nth(B Issue 4) **둘 다 전수 재현·반증 완료.** "크래시" 숙제는 닫힘.
- 남은 실질 리스크는 *크래시가 아니라 silent blindness*: throw난 틱의 조용한 중단(스캔/prune 누락), C-1 short-lived, C-2 비재귀, M-4/Issue 8 overflow.
- sec-stream 1순위 = **C-1·C-2(관측 모델)**. tick try/catch는 *크래시 방지*가 아니라 *throw난 틱이 통째 날아가지 않게*(파일 단위 격리)가 진짜 이유로 정정됨.

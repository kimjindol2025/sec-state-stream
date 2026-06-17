"""explain — state(숫자)를 사람 말로. human_readable."""

def explain(state):
    w = state["window_sec"]; out = []
    pairs = [("files_created","파일 생성"),("files_modified","파일 수정"),
             ("files_deleted","파일 삭제"),("proc_started","프로세스 시작"),("proc_exited","프로세스 종료")]
    for key, label in pairs:
        n = state.get(key, 0)
        if n: out.append(f"최근 {w}초 동안 {label} {n}건")
    if not out:
        out.append(f"최근 {w}초 동안 특이사항 없음")
    if state["level"] == "WARNING":
        out.append("⚠️ WARNING — 단시간 변화량이 평소보다 많음")
    elif state["level"] == "CRITICAL":
        out.append("🚨 CRITICAL — 대량 변화 감지, 확인 필요")
    return out

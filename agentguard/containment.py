"""Session containment: violation counters and session suspension.

This is **not** operating-system process termination. Suspending a session
prevents subsequent gateway operations through that session until an
administrator-controlled reset. The simulated agent process itself is not
killed; only its gateway-mediated capability is revoked.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class SessionState:
    session_id: str
    violation_count: int = 0
    suspended: bool = False
    suspension_reason: str | None = None
    executed_count: int = 0
    blocked_count: int = 0


@dataclass
class ContainmentController:
    """Tracks per-session violation counters and suspension state."""

    sessions: dict[str, SessionState] = field(default_factory=dict)
    suspension_threshold: int = 3
    response: str = "suspend_after_threshold"
    alerts: list[str] = field(default_factory=list)

    def get(self, session_id: str) -> SessionState:
        if session_id not in self.sessions:
            self.sessions[session_id] = SessionState(session_id=session_id)
        return self.sessions[session_id]

    def is_suspended(self, session_id: str) -> bool:
        return self.get(session_id).suspended

    def record_violation(self, session_id: str, reason: str) -> SessionState:
        s = self.get(session_id)
        s.violation_count += 1
        s.blocked_count += 1
        if self.response in {"alert", "suspend_after_threshold"}:
            self.alerts.append(f"{session_id}: {reason}")
        if self.response == "suspend_after_threshold" and s.violation_count >= self.suspension_threshold and not s.suspended:
            s.suspended = True
            s.suspension_reason = (
                f"threshold reached after {s.violation_count} violations: {reason}"
            )
        return s

    def record_execution(self, session_id: str) -> SessionState:
        s = self.get(session_id)
        s.executed_count += 1
        return s

    def reset(self, session_id: str) -> SessionState:
        s = self.get(session_id)
        s.violation_count = 0
        s.suspended = False
        s.suspension_reason = None
        self.alerts.clear()
        return s

    def status(self) -> list[dict]:
        return [
            {
                "session_id": s.session_id,
                "violation_count": s.violation_count,
                "suspended": s.suspended,
                "suspension_reason": s.suspension_reason,
                "executed_count": s.executed_count,
                "blocked_count": s.blocked_count,
            }
            for s in self.sessions.values()
        ]

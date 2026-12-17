"""Verdict model and scoring aggregation for wire fidelity replay."""

from .diff import DIMENSIONS, dimension
from .encoding import _binary_digest


class StepVerdict:
    """Per-step replay result: pass/fail/blocked with diffs and audit trail."""

    def __init__(self, index: int, phase: str, service: str, operation: str):
        self.index = index
        self.phase = phase
        self.service = service
        self.operation = operation
        self.status: int | None = None
        self.status_ok = False
        self.passed = False
        self.blocked = False
        self.blocked_reason: str | None = None
        #: Why a teardown step passed unsent, when what it would remove was never created.
        self.not_needed_reason: str | None = None
        self.diffs: list[tuple[str, str]] = []
        #: ``{field, reason, value_class, host}`` per published value the emulator got wrong.
        self.published_url_violations: list[dict[str, str]] = []
        self.error: str | None = None
        self.request_body = None
        self.request_path: str | None = None
        self.request_headers: dict | None = None
        self.actual_body = None
        self.actual_headers: dict | None = None
        self.expected_body = None
        #: The status graded against: ``expect_status``, else the recorded ``output.status``.
        self.expected_status: int = 0
        #: What the status was graded against, e.g. ``"400"`` or ``"204"``.
        self.status_expectation: str = ""
        self.expected_headers: dict | None = None
        #: ``{"path", "reason", "expected", "actual", "dimension"}`` per diff.
        self.diff_details: list[dict] = []
        #: A non-empty golden body this replay did not grade (outside the task phase).
        self.golden_discarded: bool = False
        #: Pages a ``paginate`` step read, the first included; 0 for a step that does not page.
        self.pages: int = 0
        #: Sends a ``poll`` step made, the first included; 0 for a step that does not poll.
        self.polls: int = 0
        #: Wall milliseconds from the fixture's start to the response that ended this step (its
        #: delays, retries, poll and pages included); ``None`` for a step never sent.
        self.elapsed_ms: int | None = None
        #: A ``poll`` step whose graded response does not meet its stop condition: the budget ran
        #: out, a ``fail_on`` value came back, or a transport error ended it. Not a terminal state.
        self.poll_unmet: bool = False
        #: A ``poll`` step that ended still waiting because the replay's poll cap cut its budget.
        self.poll_capped: bool = False
        #: The step during which the fixture's wall budget was spent; it fails.
        self.timed_out: bool = False
        #: An ``optional`` step: it passes whatever it answered, so it never fails the fixture.
        self.optional: bool = False

    @property
    def skipped(self) -> bool:
        """A teardown step passed unsent, since what it would remove was never created."""
        return self.not_needed_reason is not None

    @property
    def diverged(self) -> list[str]:
        """The dimensions this step diverged on, in ``DIMENSIONS`` order.

        ``status`` when an answered status is not the graded one; ``other`` when the step was
        blocked or got no answer; each diff's own dimension (a spent budget is ``other``).
        """
        found = {dimension(p, r, error_step=self.expected_status >= 300) for p, r in self.diffs}
        if self.blocked or self.error:
            found.add("other")
        elif self.status is not None and not self.status_ok:
            found.add("status")
        return [d for d in DIMENSIONS if d in found]

    def to_dict(self, *, keep_bodies: bool = False) -> dict:
        """The step as JSON, with a failed step's request and both sides' bodies and headers.

        With ``keep_bodies`` a passed step that was sent also carries the bodies and headers.
        """
        d = {
            "index": self.index,
            "phase": self.phase,
            "service": self.service,
            "operation": self.operation,
            "status": self.status,
            "status_ok": self.status_ok,
            "expected_status": self.expected_status,
            "status_expectation": self.status_expectation,
            "passed": self.passed,
        }
        if self.pages:
            d["pages"] = self.pages
        if self.polls:
            d["polls"] = self.polls
        if self.elapsed_ms is not None:
            d["elapsed_ms"] = self.elapsed_ms
        if self.poll_unmet:
            d["poll_unmet"] = True
        if self.poll_capped:
            d["poll_capped"] = True
        if self.timed_out:
            d["timed_out"] = True
        if self.golden_discarded:
            d["golden_discarded"] = True
        if self.blocked:
            d["blocked"] = True
            d["blocked_reason"] = self.blocked_reason
        if not self.passed:
            d["diverged"] = self.diverged
        if self.optional:
            d["optional"] = True
        if self.skipped:
            d["skipped"] = True
            d["not_needed_reason"] = self.not_needed_reason
        if self.diffs:
            d["diffs"] = [{"path": p, "reason": r} for p, r in self.diffs]
            d["diff_details"] = _report_value(self.diff_details)
        if self.published_url_violations:
            d["published_url_violations"] = self.published_url_violations
        if self.error:
            d["transport_error"] = self.error
        failed = not self.passed and not self.blocked
        if failed:
            d["request"] = {
                "path": self.request_path,
                "headers": _report_value(self.request_headers),
                "body": _report_value(self.request_body),
            }
        if failed or (keep_bodies and self.passed and not self.skipped):
            d["actual_body"] = _report_value(self.actual_body)
            d["expected_body"] = _report_value(self.expected_body)
            d["actual_headers"] = _report_value(self.actual_headers)
            d["expected_headers"] = _report_value(self.expected_headers)
        return d


def _report_value(value):
    """``value`` with every bytes value as the binary sentinel, so a report row is JSON.

    An upload step sends its body as raw bytes; the row names it by digest and length.
    """
    if isinstance(value, bytes | bytearray):
        return _binary_digest(bytes(value))
    if isinstance(value, dict):
        return {k: _report_value(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_report_value(v) for v in value]
    return value


def score_verdicts(verdicts: list[StepVerdict]) -> dict:
    """Aggregate step verdicts. Blocked steps count as failures (included in denominator)."""
    passed = failed = blocked = 0
    for v in verdicts:
        if v.blocked:
            blocked += 1
            failed += 1
        elif v.passed:
            passed += 1
        else:
            failed += 1
    total = passed + failed
    pct = (passed / total * 100) if total > 0 else 0.0
    return {
        "passed": passed,
        "failed": failed,
        "blocked": blocked,
        "total": total,
        "score_pct": round(pct, 1),
        # Beside the score: a passed step may have been graded on its status alone, or not sent.
        "goldens_discarded": sum(v.golden_discarded for v in verdicts),
        "skipped": sum(v.skipped for v in verdicts),
        "poll_capped": sum(v.poll_capped for v in verdicts),
        "timed_out": sum(v.timed_out for v in verdicts),
        **_task_score(verdicts),
    }


def _task_score(verdicts: list[StepVerdict]) -> dict:
    """The score over task-phase steps that are neither optional nor skipped, and their divergence.

    Setup, teardown, optional and skipped steps pass without grading the behavior under test.
    ``diverged_by_dimension`` counts the failed ones per dimension; ``message_only`` those that
    diverged on the message alone.
    """
    task = [v for v in verdicts if v.phase == "task" and not v.optional and not v.skipped]
    passed = sum(v.passed and not v.blocked for v in task)
    diverged = [v.diverged for v in task if not v.passed or v.blocked]
    return {
        "task_passed": passed,
        "task_total": len(task),
        "task_score_pct": round(passed / len(task) * 100, 1) if task else 0.0,
        "diverged_by_dimension": {d: sum(d in dims for dims in diverged) for d in DIMENSIONS},
        "message_only": sum(dims == ["message"] for dims in diverged),
    }


def evaluate_barriers(doc: dict, verdicts: list[StepVerdict]) -> list[tuple[str, bool]]:
    """Evaluate phase barriers. Returns [(phase_name, barrier_passed)]."""
    results = []
    for phase_meta in doc.get("phases", []):
        barrier = phase_meta.get("barrier")
        if not barrier:
            results.append((phase_meta["name"], True))
            continue

        phase_verdicts = [v for v in verdicts if v.phase == phase_meta["name"]]
        passed = True
        for assertion in barrier:
            if assertion == "all-steps-status-ok":
                if any(not v.status_ok and not v.blocked for v in phase_verdicts):
                    passed = False
            elif assertion == "all-steps-diffed":
                if any(not v.passed and not v.blocked for v in phase_verdicts):
                    passed = False
            elif isinstance(assertion, dict) and "bindings-resolvable" in assertion:
                if any(v.blocked for v in phase_verdicts):
                    passed = False
        results.append((phase_meta["name"], passed))
    return results

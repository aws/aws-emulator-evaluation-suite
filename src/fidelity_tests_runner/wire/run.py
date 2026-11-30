"""Run one wire fidelity test file against an emulator: validate, replay, grade, report.

A wire fidelity test that is not valid JSON, is not a ``sim2real-fixture/v3`` document or cannot
be replayed is an input error (``FixtureRefused``), raised before anything is sent. A replayed wire
fidelity test passes when every step passes; its report carries each step's outcome and the test's
verdict and kind.
"""

import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from botocore.credentials import Credentials

from fidelity_tests_runner import egress, isolate, manifest, verdicts
from fidelity_tests_runner.behavioral.harness import VERDICT_ERROR, VERDICT_FAILED, VERDICT_PASSED
from fidelity_tests_runner.manifest import KIND_WIRE
from fidelity_tests_runner.trust import emulator_tls

from .caller import EMULATOR_ACCOUNT, BotocoreCaller
from .replay import (
    FIXTURE_BUDGET_S,
    SCHEMA_V3,
    DocumentOutcome,
    replay_documents,
    replayable_reason,
    unroutable_status,
)

logger = logging.getLogger("fidelity_tests_runner.wire.run")

#: The directory a suite keeps its wire fidelity tests in: ``wire/<service>/<stem>.json``.
WIRE_DIR = KIND_WIRE


class FixtureRefused(ValueError):
    """The file is not a replayable ``sim2real-fixture/v3`` document; nothing was sent."""


def is_wire_fixture(path: Path) -> bool:
    """Whether ``path`` is a ``*.json`` file under a ``wire/`` directory."""
    return path.suffix == ".json" and WIRE_DIR in path.resolve().parent.parts


def load_fixture(path: Path) -> dict:
    """The wire fidelity test at ``path``, a replayable v3 document; else ``FixtureRefused``."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FixtureRefused(f"{path.name}: not a JSON document: {exc}") from None
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA_V3:
        found = doc.get("schema") if isinstance(doc, dict) else type(doc).__name__
        raise FixtureRefused(f"{path.name}: schema {found!r}, not {SCHEMA_V3}")
    if reason := replayable_reason(doc):
        raise FixtureRefused(f"{path.name}: cannot be replayed: {reason}")
    return doc


def manifest_row(path: Path) -> dict:
    """The suite manifest's row for the wire fidelity test ``<root>/wire/<service>/<stem>.json``."""
    return manifest.row_of(path, KIND_WIRE)


@dataclass
class FixtureResult:
    """One wire fidelity test's outcome as the runner reports it."""

    fixture_id: str
    service: str
    verdict: str
    kind: str
    duration_ms: float
    detail: str | None
    budget_s: float | None
    outcome: DocumentOutcome
    #: ``trust``'s status for the endpoint's TLS.
    emulator_tls: str = ""
    published_url_violations: list[dict[str, str]] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.verdict == VERDICT_PASSED

    def entry(self) -> dict[str, Any]:
        """The report's ``fixture`` object: the wire fidelity test's verdict, kind, score, steps."""
        entry: dict[str, Any] = {
            "fixture_id": self.fixture_id,
            "service": self.service,
            "verdict": self.verdict,
            "kind": self.kind,
            "duration_ms": self.duration_ms,
            "detail": self.detail,
            "score": self.outcome.score,
            "steps": [v.to_dict() for v in self.outcome.verdicts],
        }
        if self.budget_s:
            entry["budget_s"] = self.budget_s
        if self.outcome.replay_error:
            entry["replay_error"] = self.outcome.replay_error
        if self.published_url_violations:
            entry["published_url_violations"] = self.published_url_violations
        return entry


def classify(outcome: DocumentOutcome) -> tuple[str, str]:
    """``(verdict, kind)`` of a replayed wire fidelity test, in ``verdicts``' vocabulary.

    A failed or blocked step fails it: ``timeout`` when it spent the budget, ``not_implemented``
    when the first failed step got an answer saying the operation is not routed,
    ``published_url`` when every failed step diverged only on published values. A replay that
    raised is a runner fault, and nothing listening is ``not_up``; both are errors.
    """
    if outcome.not_up:
        return VERDICT_ERROR, verdicts.KIND_NOT_UP
    if outcome.replay_error:
        return VERDICT_ERROR, verdicts.KIND_RUNNER_FAULT
    if outcome.passed:
        return VERDICT_PASSED, verdicts.KIND_PASSED
    if outcome.timed_out:
        return VERDICT_FAILED, verdicts.KIND_TIMEOUT
    failed = [v for v in outcome.verdicts if v.blocked or not v.passed]
    if failed and not failed[0].blocked and unroutable_status(failed[0]):
        return VERDICT_FAILED, verdicts.KIND_NOT_IMPLEMENTED
    if failed and all(_published_only(v) for v in failed):
        return VERDICT_FAILED, verdicts.KIND_PUBLISHED_URL
    return VERDICT_FAILED, verdicts.KIND_FAILED


def _published_only(v) -> bool:
    """Whether a failed step answered the graded status and diverged only on published values."""
    fields = {d["field"].lower() for d in v.published_url_violations}
    return v.status_ok and bool(fields) and {p.lower() for p, _ in v.diffs} <= fields


def detail_of(outcome: DocumentOutcome) -> str | None:
    """The first failed step, in one line: what was sent and how it diverged; None on a pass."""
    if outcome.replay_error:
        return outcome.replay_error
    s = outcome.score
    for v in outcome.verdicts:
        if v.passed and not v.blocked:
            continue
        label = f"step {v.index} {v.phase}/{v.service}.{v.operation}"
        if v.blocked:
            return f"{label} blocked: {v.blocked_reason}"
        why = " | ".join(f"{p}: {r}" for p, r in v.diffs[:3])
        if v.error:
            why = why or v.error
        elif not v.status_ok:
            why = f"status {v.status}, expected {v.status_expectation}" + (
                f" | {why}" if why else ""
            )
        return f"{label}: {why} ({s.get('passed', 0)}/{s.get('total', 0)} steps passed)"
    return None


def run_fixture(
    path: Path,
    doc: dict,
    *,
    endpoint: str,
    region: str,
    credentials: Credentials,
    verify_ssl: bool | str = True,
    own_hosts: list[str] | None = None,
    budget_s: float = FIXTURE_BUDGET_S,
    poll_cap_s: float | None = None,
) -> FixtureResult:
    """Replay a wire fidelity test ``load_fixture`` accepted, isolated like a behavioral one."""
    row = manifest_row(path)
    fixture_id = str(row.get("fixture_id") or doc.get("id") or path.stem)
    service = str(row.get("service") or path.resolve().parent.name)
    verify, tls = emulator_tls(endpoint, verify_ssl)
    started = time.perf_counter()
    with isolate.isolated(verify):
        caller = BotocoreCaller(
            endpoint, region, credentials, verify_ssl=verify_ssl, own_hosts=own_hosts
        )
        with egress.guarding(caller.endpoint, caller.own_hosts.entries):
            (outcome,) = replay_documents(
                [(fixture_id, doc)],
                caller,
                EMULATOR_ACCOUNT,
                region,
                poll_cap_s=poll_cap_s,
                budget_s=budget_s,
            )
    verdict, kind = classify(outcome)
    duration_ms = (time.perf_counter() - started) * 1000
    logger.info("[wire/%s] %s ... %s (%.0fms)", service, fixture_id, verdict, duration_ms)
    return FixtureResult(
        fixture_id=fixture_id,
        service=service,
        verdict=verdict,
        kind=kind,
        duration_ms=round(duration_ms, 1),
        detail=detail_of(outcome),
        budget_s=budget_s,
        outcome=outcome,
        emulator_tls=tls,
        published_url_violations=[d for v in outcome.verdicts for d in v.published_url_violations],
    )

"""association-under-a-closed-change-calendar-is-skipped-and-a-new-one-under-it-open-succeeds."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "association-under-a-closed-change-calendar-is-skipped-and-a-new-one-under-it-open-succeeds"
GROUP = "association-calendar"
SERVICES = ["ssm"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_OPEN = ("Pending", "InProgress")
_ASSOCIATION_ID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap_s: float) -> float:
    """A poll deadline under the time left, kept clear of the cleanup that follows."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    return max(5.0, min(cap_s, left - 60.0))


def _command(word: str) -> str:
    return json.dumps({
        "schemaVersion": "2.2",
        "description": "Echoes one word on Linux nodes.",
        "mainSteps": [{
            "action": "aws:runShellScript",
            "name": "speak",
            "inputs": {"runCommand": [f"echo {word}"]},
        }],
    })


def _runs(ctx, ssm, association_id: str) -> dict:
    """Every execution of one association, keyed by ExecutionId, following NextToken to the end."""
    runs, token = {}, None
    while True:
        kwargs = {"AssociationId": association_id, "MaxResults": 50}
        if token:
            kwargs["NextToken"] = token
        page = ssm.describe_association_executions(**kwargs)
        for row in page["AssociationExecutions"]:
            runs[row["ExecutionId"]] = row
        token = page.get("NextToken")
        if not token:
            return runs
        if (ctx.time_left() or 600.0) < 30:
            raise AssertionError("ran out of time paging association executions")


def _until(read, ok, budget_s: float, what: str):
    """Read, then back off from 2 s to 8 s, until ``ok(value)``; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}; last {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _settled_beyond(seen: set):
    """A predicate true once some run not in ``seen`` exists and every run has finished."""
    return lambda runs: bool(set(runs) - seen) and all(
        r["Status"] not in _OPEN for r in runs.values()
    )

def _calendar(*events: str) -> str:
    """A DEFAULT_CLOSED Change Calendar holding ``events``, each a VEVENT block."""
    lines = ["BEGIN:VCALENDAR", "PRODID:-//Example//Gate//EN", "VERSION:2.0",
             "X-CALENDAR-TYPE:DEFAULT_CLOSED"]
    for block in events:
        lines.extend(block.split("\n"))
    lines.append("END:VCALENDAR")
    return "\n".join(lines)


def _active(ctx, ssm, name: str) -> None:
    """Wait for a new document version to finish processing."""
    _until(lambda: ssm.describe_document(Name=name)["Document"]["Status"],
           lambda st: st == "Active", _budget(ctx, 120.0), f"document {name} becoming Active")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """While its DEFAULT_CLOSED calendar is closed an association's creation run ends Skipped with
    ChangeCalendarStateClosed; once an event spans now, a new association's creation run succeeds.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/systems-manager-change-calendar.html
    """
    ssm = ctx.client("ssm")
    doc = ctx.unique_name("sim2real-gate-doc-")
    ssm.create_document(Name=doc, Content=_command("gated"), DocumentType="Command",
                        DocumentFormat="JSON", Tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda n=doc: ssm.delete_document(Name=n), "InvalidDocument"))
    cal = ctx.unique_name("sim2real-gate-cal-")
    ssm.create_document(Name=cal, Content=_calendar(), DocumentType="ChangeCalendar",
                        DocumentFormat="TEXT", Tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda n=cal: ssm.delete_document(Name=n), "InvalidDocument"))
    _active(ctx, ssm, cal)
    state = ssm.get_calendar_state(CalendarNames=[cal])["State"]
    assert state == "CLOSED", f"a DEFAULT_CLOSED calendar with no events reads {state!r}"

    # A tag key unique to this run matches no node, so each run touches nothing.
    nobody = [{"Key": f"tag:{ctx.unique_name('sim2real-gate-key-')}", "Values": ["absent"]}]

    def associate(role: str, extra: dict) -> str:
        made = ssm.create_association(Name=doc, Targets=nobody, Tags=_LABEL,
                                      AssociationName=ctx.unique_name(f"sim2real-gate-{role}-"),
                                      **extra)["AssociationDescription"]
        aid = made["AssociationId"]
        ctx.on_cleanup(_teardown(lambda a=aid: ssm.delete_association(AssociationId=a),
                                 "AssociationDoesNotExist"))
        assert re.fullmatch(_ASSOCIATION_ID, aid), f"the {role} association id reads {aid!r}"
        return aid

    def creation_run(role: str, aid: str) -> list:
        runs = _until(lambda: _runs(ctx, ssm, aid), _settled_beyond(set()),
                      _budget(ctx, 180.0), f"the {role} association's creation run")
        return sorted((r["Status"], r["DetailedStatus"]) for r in runs.values())

    ids = {role: associate(role, extra)
           for role, extra in (("gated", {"CalendarNames": [cal]}), ("ungated", {}))}
    _until(lambda: ssm.describe_association(AssociationId=ids["gated"])["AssociationDescription"],
           lambda d: d.get("CalendarNames") == [cal], _budget(ctx, 90.0),
           "the gated association reading back its calendar")
    ungated = creation_run("ungated", ids["ungated"])
    assert ungated == [("Success", "Success")], f"the ungated creation run read {ungated!r}"
    gated = creation_run("gated", ids["gated"])
    assert gated == [("Skipped", "ChangeCalendarStateClosed")], (
        f"the creation run under a closed calendar read {gated!r}"
    )

    now = datetime.now(timezone.utc)
    stamp = "%Y%m%dT%H%M%SZ"
    event = "\n".join([
        "BEGIN:VEVENT", f"UID:{ctx.unique_name('window-')}", f"DTSTAMP:{now.strftime(stamp)}",
        f"DTSTART:{(now - timedelta(hours=2)).strftime(stamp)}",
        f"DTEND:{(now + timedelta(hours=4)).strftime(stamp)}",
        "SUMMARY:open change window", "END:VEVENT",
    ])
    version = ssm.update_document(Name=cal, Content=_calendar(event), DocumentVersion="$LATEST",
                                  DocumentFormat="TEXT")["DocumentDescription"]["DocumentVersion"]
    assert version == "2", f"the calendar's first update is numbered {version!r}"
    _active(ctx, ssm, cal)
    ssm.update_document_default_version(Name=cal, DocumentVersion=version)
    _until(lambda: ssm.get_calendar_state(CalendarNames=[cal])["State"], lambda st: st == "OPEN",
           _budget(ctx, 120.0), "the calendar reading OPEN inside its event")

    reopened = associate("opened", {"CalendarNames": [cal]})
    opened = creation_run("opened", reopened)
    assert opened == [("Success", "Success")], (
        f"the creation run under the open calendar read {opened!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

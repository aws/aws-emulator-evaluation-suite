"""update-association-naming-a-calendar-that-does-not-exist-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-association-naming-a-calendar-that-does-not-exist-rejected"
GROUP = "association-calendar"
SERVICES = ["ssm"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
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


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _backend_request_id(message: str) -> str:
    """The request id the refusal's message quotes, shape-checked as a UUID."""
    found = re.search(r"Request ID: ([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12});", message)
    assert found, f"the refusal message quotes no request id: {message!r}"
    return found.group(1)


def _versions(ssm, aid: str) -> list:
    """The association's version numbers ListAssociationVersions lists, every page, in order."""
    found, token = [], None
    while True:
        kwargs = {"AssociationId": aid, **({"NextToken": token} if token else {})}
        page = ssm.list_association_versions(**kwargs)
        found.extend(v["AssociationVersion"] for v in page["AssociationVersions"])
        token = page.get("NextToken")
        if not token:
            return sorted(found, key=int)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateAssociation refuses a CalendarNames entry naming no document and consumes no version:
    the association stays at version 1, and the same update naming a ChangeCalendar becomes version 2.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_UpdateAssociation.html
    """
    ssm = ctx.client("ssm")
    doc = ctx.unique_name("sim2real-calgone-doc-")
    ssm.create_document(Name=doc, Content=_command("gone"), DocumentType="Command",
                        DocumentFormat="JSON", Tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda n=doc: ssm.delete_document(Name=n), "InvalidDocument"))
    cal = ctx.unique_name("sim2real-calgone-cal-")
    ssm.create_document(Name=cal, Content=_calendar(), DocumentType="ChangeCalendar",
                        DocumentFormat="TEXT", Tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda n=cal: ssm.delete_document(Name=n), "InvalidDocument"))
    _active(ctx, ssm, cal)

    nobody = [{"Key": f"tag:{ctx.unique_name('sim2real-calgone-key-')}", "Values": ["absent"]}]
    made = ssm.create_association(Name=doc, Targets=nobody, Tags=_LABEL,
                                  AssociationName=ctx.unique_name("sim2real-calgone-"))
    aid = made["AssociationDescription"]["AssociationId"]
    ctx.on_cleanup(_teardown(lambda a=aid: ssm.delete_association(AssociationId=a),
                             "AssociationDoesNotExist"))
    assert re.fullmatch(_ASSOCIATION_ID, aid), f"the association id reads {aid!r}"

    missing = ctx.unique_name("sim2real-calgone-never-")
    code, message = _refusal(lambda: ssm.update_association(AssociationId=aid,
                                                            CalendarNames=[missing]))
    request_id = _backend_request_id(message)
    want = (
        "ValidationException",
        f"The specified Change Calendar Document '{missing}' does not exist. "
        f"(Service: AmazonSSM; Status Code: 400; Error Code: InvalidDocument; "
        f"Request ID: {request_id}; Proxy: null)",
    )
    assert (code, message) == want, f"a calendar that does not exist gave {(code, message)!r}"

    unchanged = ssm.describe_association(AssociationId=aid)["AssociationDescription"]
    assert (unchanged["AssociationVersion"], unchanged.get("CalendarNames") or []) == ("1", []), (
        f"after the refusal the association is at version {unchanged['AssociationVersion']!r} "
        f"naming {len(unchanged.get('CalendarNames') or [])} calendar(s)"
    )
    listed = _until(lambda: _versions(ssm, aid), lambda vs: "1" in vs, _budget(ctx, 90.0),
                    "version 1 in the association's version history")
    assert listed == ["1"], f"after the refusal the version history lists {listed!r}"

    applied = ssm.update_association(AssociationId=aid, CalendarNames=[cal])
    applied = applied["AssociationDescription"]
    assert (applied["AssociationVersion"], applied.get("CalendarNames")) == ("2", [cal]), (
        f"the update naming the calendar read back version {applied['AssociationVersion']!r} "
        f"naming {len(applied.get('CalendarNames') or [])} calendar(s)"
    )
    reread = _until(
        lambda: ssm.describe_association(AssociationId=aid)["AssociationDescription"],
        lambda d: d["AssociationVersion"] == "2", _budget(ctx, 90.0),
        "a fresh read of the association at version 2",
    )
    assert reread.get("CalendarNames") == [cal], (
        f"a fresh read of version 2 names {len(reread.get('CalendarNames') or [])} calendar(s)"
    )
    history = _until(lambda: _versions(ssm, aid), lambda vs: "2" in vs, _budget(ctx, 90.0),
                     "version 2 in the association's version history")
    assert history == ["1", "2"], f"after the accepted update the version history lists {history!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

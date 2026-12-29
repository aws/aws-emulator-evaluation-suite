"""alias-create-get-delete-audited-with-each-read-only-flag."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-create-get-delete-audited-with-each-read-only-flag"
GROUP = "audit"
SERVICES = ["cloudtrail", "payment-cryptography"]

# Event history typically lists a management event within minutes and promises fifteen.
_AUDIT_WAIT_S = 1080.0
_SOURCE = "payment-cryptography.amazonaws.com"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> ClientError:
    """The error ``fn`` raises; returning normally fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"expected a refusal, got {answer!r}")


def _records(ct, names: list[str], start: datetime.datetime) -> dict[str, dict]:
    """Event-history records of the given event names since ``start``, by request id."""
    out: dict[str, dict] = {}
    for name in names:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": name}],
            StartTime=start,
        )
        for page in pages:
            for event in page["Events"]:
                body = json.loads(event["CloudTrailEvent"])
                out[body.get("requestID", "")] = body
    return out


def _await_all(ctx, ct, wanted: dict[str, str], start: datetime.datetime) -> dict[str, dict]:
    """Poll until every request id in ``wanted`` (id -> event name) has its record."""
    left = ctx.time_left()
    budget = _AUDIT_WAIT_S if left is None else max(5.0, min(_AUDIT_WAIT_S, left - 90.0))
    deadline = time.monotonic() + budget
    names = sorted(set(wanted.values()))
    pause = 2.0
    while True:
        seen = _records(ct, names, start)
        if all(rid in seen for rid in wanted):
            return {rid: seen[rid] for rid in wanted}
        if time.monotonic() > deadline:
            lacking = sorted(wanted[rid] for rid in wanted if rid not in seen)
            raise AssertionError(f"event history still lacks {lacking!r} after {budget:.0f} s")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Each alias call is audited under its own request id: CreateAlias and DeleteAlias as writes,
    GetAlias as a read, and the GetAlias after the delete with ResourceNotFoundException.
    """
    pc = ctx.client("payment-cryptography")
    ct = ctx.client("cloudtrail")
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)

    alias = ctx.unique_name("alias/sim2real-xsvc-trail-")
    made = pc.create_alias(AliasName=alias)
    ctx.on_cleanup(_teardown(lambda a=alias: pc.delete_alias(AliasName=a),
                             "ResourceNotFoundException"))
    assert made["Alias"] == {"AliasName": alias}, f"CreateAlias returned {made['Alias']!r}"

    read = pc.get_alias(AliasName=alias)
    assert read["Alias"] == {"AliasName": alias}, f"GetAlias returned {read['Alias']!r}"

    dropped = pc.delete_alias(AliasName=alias)
    gone = _refused(lambda: pc.get_alias(AliasName=alias))
    got = (gone.response["Error"]["Code"], gone.response["Error"].get("Message"))
    assert got == ("ResourceNotFoundException", ""), f"GetAlias after the delete answered {got!r}"
    again = _refused(lambda: pc.delete_alias(AliasName=alias))
    got = (again.response["Error"]["Code"], again.response["Error"].get("Message"))
    assert got == ("ResourceNotFoundException", ""), f"a second DeleteAlias answered {got!r}"

    wanted = {
        made["ResponseMetadata"]["RequestId"]: "CreateAlias",
        read["ResponseMetadata"]["RequestId"]: "GetAlias",
        dropped["ResponseMetadata"]["RequestId"]: "DeleteAlias",
        gone.response["ResponseMetadata"]["RequestId"]: "GetAlias",
    }
    assert len(wanted) == 4, "two calls shared a request id"
    found = _await_all(ctx, ct, wanted, start)

    observed = [
        (r.get("eventSource"), r.get("eventName"), r.get("readOnly"), r.get("errorCode"),
         (r.get("requestParameters") or {}).get("aliasName"))
        for r in found.values()
    ]
    expected = [
        (_SOURCE, "CreateAlias", False, None, alias),
        (_SOURCE, "GetAlias", True, None, alias),
        (_SOURCE, "DeleteAlias", False, None, alias),
        (_SOURCE, "GetAlias", True, "ResourceNotFoundException", alias),
    ]
    assert observed == expected, f"audited calls read {observed!r}, expected {expected!r}"
    for record in found.values():
        assert record.get("eventCategory") == "Management" and record.get("managementEvent") is True, (
            f"{record.get('eventName')} was recorded as category {record.get('eventCategory')!r}"
        )
        assert record.get("recipientAccountId") == ctx.account, (
            f"{record.get('eventName')} was recorded for another account"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

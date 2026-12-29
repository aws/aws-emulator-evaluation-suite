"""duplicate-create-keyspace-rejected-and-audited-with-error-code."""

from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "duplicate-create-keyspace-rejected-and-audited-with-error-code"
GROUP = "eventing"
SERVICES = ["cloudtrail", "keyspaces"]

# CloudTrail documents event-history delivery as about 5 minutes on average, not as a bound.
_DELIVERY_BUDGET_S = 900.0
_STATE_BUDGET_S = 180.0
_SOURCE = "cassandra.amazonaws.com"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, budget_s, margin_s=60.0):
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - margin_s))
    return time.monotonic() + cap


def _await_read(ctx, read, what):
    """Call ``read()`` until it stops answering ResourceNotFoundException."""
    end = _deadline(ctx, _STATE_BUDGET_S)
    while True:
        try:
            return read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > end:
            raise AssertionError(f"{what} never became readable")
        time.sleep(2.0)


def _await_gone(ctx, read, what):
    """Call ``read()`` until it answers ResourceNotFoundException; returns that message."""
    end = _deadline(ctx, _STATE_BUDGET_S)
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return exc.response["Error"]["Message"]
            raise
        if time.monotonic() > end:
            raise AssertionError(f"{what} still readable after its delete")
        time.sleep(2.0)


def _drop_keyspace(ctx, ks, name):
    ks.delete_keyspace(keyspaceName=name)
    _await_gone(ctx, lambda: ks.get_keyspace(keyspaceName=name), f"keyspace {name!r}")


def _records(ct, event_name, since, match):
    """Keyspaces records named ``event_name`` since ``since`` whose request carries ``match``."""
    found = []
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": event_name}],
        StartTime=since,
    )
    for page in pages:
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            params = record.get("requestParameters") or {}
            if record.get("eventSource") != _SOURCE:
                continue
            if all(params.get(k) == v for k, v in match.items()):
                found.append(record)
    return found


def _await_records(ctx, ct, event_name, since, match, count=1):
    """Poll event history, backing off from 2 s, until ``count`` distinct records arrive."""
    end = _deadline(ctx, _DELIVERY_BUDGET_S)
    pause = 2.0
    while True:
        try:
            found = _records(ct, event_name, since, match)
        except ClientError as exc:
            # LookupEvents allows two requests a second per account.
            if exc.response["Error"]["Code"] != "ThrottlingException":
                raise
            found = []
        if len({r["eventID"] for r in found}) >= count:
            return found
        if time.monotonic() > end:
            raise AssertionError(
                f"{len(found)} of {count} {event_name} record(s) from {_SOURCE} matching "
                f"{match!r} reached event history"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CreateKeyspace for an existing name is refused with ConflictException and leaves the keyspace
    untouched; event history holds the accepted call and the refusal, audited as ALREADY_EXISTS.

    Reference: https://docs.aws.amazon.com/keyspaces/latest/devguide/logging-using-cloudtrail.html
    """
    ks = ctx.client("keyspaces")
    ct = ctx.client("cloudtrail")
    name = ctx.unique_name("sim2real_xsvc_dup_")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=1)

    created = ks.create_keyspace(keyspaceName=name, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _drop_keyspace(ctx, ks, name), "ResourceNotFoundException"))
    arn = created["resourceArn"]
    assert re.fullmatch(
        r"arn:aws[a-z-]*:cassandra:"
        + re.escape(f"{ctx.region}:{ctx.account}:/keyspace/{name}/"),
        arn,
    ), f"CreateKeyspace returned the ARN {arn!r}"
    _await_read(ctx, lambda: ks.get_keyspace(keyspaceName=name), f"keyspace {name!r}")

    code, message = _refusal(
        lambda: ks.create_keyspace(keyspaceName=name, tags=[{"key": "attempt", "value": "second"}])
    )
    assert code == "ConflictException", f"the duplicate CreateKeyspace answered {code!r}"
    assert message == f"Cannot add existing keyspace {name}", (
        f"the duplicate CreateKeyspace answered the message {message!r}"
    )
    tags_now = {
        t["key"]: t["value"]
        for page in ks.get_paginator("list_tags_for_resource").paginate(resourceArn=arn)
        for t in page["tags"]
    }
    assert tags_now == {"sim2real": CHECK}, (
        f"the refused create changed the keyspace's tags to {tags_now!r}"
    )

    records = _await_records(ctx, ct, "CreateKeyspace", since, {"keyspaceName": name}, count=2)
    by_id = {r["eventID"]: r for r in records}
    assert len(by_id) == 2, f"expected two CreateKeyspace records, got {len(by_id)}"
    outcomes = sorted(r.get("errorCode", "") for r in by_id.values())
    assert outcomes == ["", "ALREADY_EXISTS"], (
        f"the two CreateKeyspace records carried errorCode values {outcomes!r}; expected one "
        f"without an errorCode and one with ALREADY_EXISTS"
    )
    accepted = next(r for r in by_id.values() if "errorCode" not in r)
    refused = next(r for r in by_id.values() if r.get("errorCode") == "ALREADY_EXISTS")
    assert name in refused.get("errorMessage", ""), (
        f"the ALREADY_EXISTS record's errorMessage {refused.get('errorMessage')!r} does not "
        f"name the keyspace"
    )
    assert "errorMessage" not in accepted, (
        f"the accepted CreateKeyspace record carried {accepted.get('errorMessage')!r}"
    )
    assert accepted["eventTime"] <= refused["eventTime"], (
        f"the accepted record ({accepted['eventTime']}) is later than the refused one "
        f"({refused['eventTime']})"
    )
    for record in by_id.values():
        assert record["readOnly"] is False, f"readOnly was {record.get('readOnly')!r}"
        assert record["eventCategory"] == "Management", (
            f"eventCategory was {record.get('eventCategory')!r}"
        )
        assert record["recipientAccountId"] == ctx.account, "a record names another account"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

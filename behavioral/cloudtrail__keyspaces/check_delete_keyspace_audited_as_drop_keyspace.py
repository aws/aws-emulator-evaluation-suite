"""delete-keyspace-audited-as-drop-keyspace."""

from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-keyspace-audited-as-drop-keyspace"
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


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _await_keyspace(ctx, ks, name):
    """GetKeyspace until the new keyspace answers."""
    end = _deadline(ctx, _STATE_BUDGET_S)
    while True:
        try:
            return ks.get_keyspace(keyspaceName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > end:
            raise AssertionError(f"keyspace {name!r} never became readable")
        time.sleep(2.0)


def _await_keyspace_gone(ctx, ks, name):
    """GetKeyspace until it answers ResourceNotFoundException; returns that refusal."""
    end = _deadline(ctx, _STATE_BUDGET_S)
    while True:
        try:
            ks.get_keyspace(keyspaceName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
            raise
        if time.monotonic() > end:
            raise AssertionError(f"keyspace {name!r} still readable after its delete")
        time.sleep(2.0)


def _drop_keyspace(ctx, ks, name):
    ks.delete_keyspace(keyspaceName=name)
    _await_keyspace_gone(ctx, ks, name)


def _records(ct, event_name, since, keyspace):
    """Keyspaces records named ``event_name`` since ``since`` whose request names ``keyspace``."""
    found = []
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": event_name}],
        StartTime=since,
    )
    for page in pages:
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            params = record.get("requestParameters") or {}
            if record.get("eventSource") == _SOURCE and params.get("keyspaceName") == keyspace:
                found.append(record)
    return found


def _await_records(ctx, ct, event_name, since, keyspace):
    """Poll event history, backing off from 2 s, until a record for ``keyspace`` arrives."""
    end = _deadline(ctx, _DELIVERY_BUDGET_S)
    pause = 2.0
    while True:
        try:
            found = _records(ct, event_name, since, keyspace)
        except ClientError as exc:
            # LookupEvents allows two requests a second per account.
            if exc.response["Error"]["Code"] != "ThrottlingException":
                raise
            found = []
        if found:
            return found
        if time.monotonic() > end:
            raise AssertionError(
                f"no {event_name} record from {_SOURCE} naming keyspace {keyspace!r} "
                f"reached event history"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A DeleteKeyspace call reaches CloudTrail event history as a cassandra.amazonaws.com
    management event named DropKeyspace that names the keyspace and its ARN, and the keyspace is gone.

    Reference: https://docs.aws.amazon.com/keyspaces/latest/devguide/logging-using-cloudtrail.html
    """
    ks = ctx.client("keyspaces")
    ct = ctx.client("cloudtrail")
    name = ctx.unique_name("sim2real_xsvc_dk_")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=1)

    created = ks.create_keyspace(
        keyspaceName=name, tags=[{"key": "sim2real", "value": CHECK}]
    )
    ctx.on_cleanup(_teardown(lambda: _drop_keyspace(ctx, ks, name), "ResourceNotFoundException"))
    arn = created["resourceArn"]
    assert re.fullmatch(
        r"arn:aws[a-z-]*:cassandra:"
        + re.escape(f"{ctx.region}:{ctx.account}:/keyspace/{name}/"),
        arn,
    ), f"CreateKeyspace returned the ARN {arn!r}"
    read = _await_keyspace(ctx, ks, name)
    assert read["keyspaceName"] == name, f"GetKeyspace named {read['keyspaceName']!r}"

    ks.delete_keyspace(keyspaceName=name)
    code, message = _await_keyspace_gone(ctx, ks, name)
    assert message == f"Keyspace {name} does not exist", (
        f"GetKeyspace on the deleted keyspace answered {code!r} {message!r}"
    )

    records = _await_records(ctx, ct, "DropKeyspace", since, name)
    assert len({r["eventID"] for r in records}) == 1, (
        f"expected one DropKeyspace record for the one delete, got {len(records)}"
    )
    record = records[0]
    assert record["readOnly"] is False, f"readOnly was {record.get('readOnly')!r}"
    assert "errorCode" not in record, f"a successful delete carried {record.get('errorCode')!r}"
    assert record["eventCategory"] == "Management", (
        f"eventCategory was {record.get('eventCategory')!r}"
    )
    assert record["recipientAccountId"] == ctx.account, "recipientAccountId is not this account"
    assert record["awsRegion"] == ctx.region, f"awsRegion was {record.get('awsRegion')!r}"
    resources = [(r.get("type"), r.get("ARN")) for r in record.get("resources") or []]
    assert resources == [("AWS::Cassandra::Keyspace", arn)], (
        f"the record's resources were {resources!r}, expected the keyspace ARN CreateKeyspace returned"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

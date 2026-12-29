"""delete-type-audited-as-drop-udt."""

from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-type-audited-as-drop-udt"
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


def _await_status(ctx, read, want, what):
    """Poll ``read()["status"]`` until ``want``; a new resource may answer not-found at first."""
    end = _deadline(ctx, _STATE_BUDGET_S)
    status = None
    while True:
        try:
            status = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if status == want:
            return
        if time.monotonic() > end:
            raise AssertionError(f"{what} stayed {status!r}, expected {want!r}")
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateType and DeleteType reach CloudTrail event history as cassandra.amazonaws.com
    management events named CreateUdt and DropUdt that name the keyspace and the type.

    Reference: https://docs.aws.amazon.com/keyspaces/latest/devguide/logging-using-cloudtrail.html
    """
    ks = ctx.client("keyspaces")
    ct = ctx.client("cloudtrail")
    keyspace = ctx.unique_name("sim2real_xsvc_du_")
    type_name = "postal_address"
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=1)

    keyspace_arn = ks.create_keyspace(
        keyspaceName=keyspace, tags=[{"key": "sim2real", "value": CHECK}]
    )["resourceArn"]
    ctx.on_cleanup(
        _teardown(lambda: _drop_keyspace(ctx, ks, keyspace), "ResourceNotFoundException")
    )
    assert re.fullmatch(
        r"arn:aws[a-z-]*:cassandra:"
        + re.escape(f"{ctx.region}:{ctx.account}:/keyspace/{keyspace}/"),
        keyspace_arn,
    ), f"CreateKeyspace returned the ARN {keyspace_arn!r}"
    _await_read(ctx, lambda: ks.get_keyspace(keyspaceName=keyspace), f"keyspace {keyspace!r}")

    _await_read(
        ctx,
        lambda: ks.create_type(
            keyspaceName=keyspace,
            typeName=type_name,
            fieldDefinitions=[
                {"name": "street", "type": "text"},
                {"name": "zip", "type": "int"},
            ],
        ),
        f"keyspace {keyspace!r} for CreateType",
    )
    _await_status(
        ctx,
        lambda: ks.get_type(keyspaceName=keyspace, typeName=type_name),
        "ACTIVE",
        f"type {type_name!r}",
    )

    ks.delete_type(keyspaceName=keyspace, typeName=type_name)
    message = _await_gone(
        ctx, lambda: ks.get_type(keyspaceName=keyspace, typeName=type_name), f"type {type_name!r}"
    )
    assert message == f"UDT {type_name} does not exist", f"GetType on the deleted type answered {message!r}"
    listed = [
        t
        for page in ks.get_paginator("list_types").paginate(keyspaceName=keyspace)
        for t in page["types"]
    ]
    assert type_name not in listed, f"ListTypes still lists the deleted type: {listed!r}"

    # The type is named only inside the CQL statement the record carries as rawquery.
    match = {"keyspaceName": keyspace}
    created = _await_records(ctx, ct, "CreateUdt", since, match)
    dropped = _await_records(ctx, ct, "DropUdt", since, match)
    for label, records in (("CreateUdt", created), ("DropUdt", dropped)):
        assert len({r["eventID"] for r in records}) == 1, (
            f"expected one {label} record for the one call, got {len(records)}"
        )
        record = records[0]
        assert record["readOnly"] is False, f"{label} readOnly was {record.get('readOnly')!r}"
        assert "errorCode" not in record, f"{label} carried {record.get('errorCode')!r}"
        assert record["eventCategory"] == "Management", (
            f"{label} eventCategory was {record.get('eventCategory')!r}"
        )
        assert record["recipientAccountId"] == ctx.account, f"{label} names another account"
        resources = [(r.get("type"), r.get("ARN")) for r in record.get("resources") or []]
        assert resources == [("AWS::Cassandra::Keyspace", keyspace_arn)], (
            f"{label} resources were {resources!r}, expected the type's keyspace ARN"
        )
    create_query = created[0]["requestParameters"].get("rawquery", "")
    assert f'CREATE TYPE "{keyspace}".{type_name}(' in create_query, (
        f"the CreateUdt record's rawquery {create_query!r} does not create {type_name!r}"
    )
    drop_query = dropped[0]["requestParameters"].get("rawquery")
    assert drop_query == f'DROP TYPE "{keyspace}".{type_name}', (
        f"the DropUdt record's rawquery was {drop_query!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

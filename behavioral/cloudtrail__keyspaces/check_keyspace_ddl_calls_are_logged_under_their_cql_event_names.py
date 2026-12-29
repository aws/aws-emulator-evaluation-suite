"""keyspace-ddl-calls-are-logged-under-their-cql-event-names."""

from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "keyspace-ddl-calls-are-logged-under-their-cql-event-names"
GROUP = "eventing"
SERVICES = ["cloudtrail", "keyspaces"]

# CloudTrail documents event history delivery as about 5 minutes on average, not as a bound.
_DELIVERY_BUDGET_S = 1200.0
_TABLE_BUDGET_S = 240.0
_GONE_BUDGET_S = 240.0
_SOURCE = "cassandra.amazonaws.com"
_THROTTLED = ("ThrottlingException", "Throttling")
_REQUEST_ID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")


def _name(ctx, prefix: str) -> str:
    """A keyspace or table name: letters, digits and underscores only, at most 48 characters."""
    return ctx.unique_name(prefix + "-").replace("-", "_")[:48]


def _wait_keyspace(ks, keyspace: str) -> dict:
    """GetKeyspace once the new keyspace is readable; creation completes asynchronously."""
    deadline = time.monotonic() + _GONE_BUDGET_S
    while True:
        try:
            return ks.get_keyspace(keyspaceName=keyspace)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"keyspace not readable {_GONE_BUDGET_S:.0f}s after its create")
        time.sleep(2.0)


def _drop_keyspace(ks, keyspace: str) -> None:
    """Delete the keyspace and its tables, then wait until reads say it is gone."""
    try:
        ks.delete_keyspace(keyspaceName=keyspace)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _GONE_BUDGET_S
    while True:
        try:
            ks.get_keyspace(keyspaceName=keyspace)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"keyspace still readable {_GONE_BUDGET_S:.0f}s after its delete")
        time.sleep(2.0)


def _wait_table_active(ks, keyspace: str, table: str) -> None:
    deadline = time.monotonic() + _TABLE_BUDGET_S
    status = None
    while time.monotonic() < deadline:
        try:
            status = ks.get_table(keyspaceName=keyspace, tableName=table)["status"]
        except ClientError as exc:
            # A table just created can read as unconfigured until its creation is visible.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if status == "ACTIVE":
            return
        time.sleep(2.0)
    raise AssertionError(f"table never reached ACTIVE in {_TABLE_BUDGET_S:.0f}s; last {status!r}")


def _request_id(response: dict, call: str) -> str:
    """The response's request id, asserted to be a UUID where it is read."""
    rid = response["ResponseMetadata"]["RequestId"]
    assert _REQUEST_ID.fullmatch(rid), (
        f"{call} answered a request id of length {len(rid)}, not a UUID"
    )
    return rid


def _history(ct, since: datetime.datetime) -> dict[str, dict]:
    """Keyspaces management events in event history since ``since``, keyed by request id."""
    found: dict[str, dict] = {}
    try:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": _SOURCE}],
            StartTime=since,
        )
        for page in pages:
            for event in page.get("Events", []):
                record = json.loads(event["CloudTrailEvent"])
                if record.get("requestID"):
                    found[record["requestID"]] = record
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _THROTTLED:
            raise
    return found


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateKeyspace, CreateType, TagResource and UntagResource reach CloudTrail event history
    under their CQL statement names (CreateKeyspace, CreateUdt, AlterTable), naming the resource.

    Reference: https://docs.aws.amazon.com/keyspaces/latest/devguide/logging-using-cloudtrail.html
    """
    ks, ct = ctx.client("keyspaces"), ctx.client("cloudtrail")
    keyspace = _name(ctx, "sim2real_xsvc_ctks")
    table = "audited_rows"
    udt = "postal_address"
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    created = ks.create_keyspace(
        keyspaceName=keyspace, tags=[{"key": "sim2real", "value": CHECK}]
    )
    ctx.on_cleanup(lambda: _drop_keyspace(ks, keyspace))
    _wait_keyspace(ks, keyspace)
    keyspace_arn = created["resourceArn"]
    arn_prefix = rf"arn:[^:]+:cassandra:{re.escape(ctx.region)}:{ctx.account}:/keyspace/"
    assert re.fullmatch(arn_prefix + re.escape(keyspace) + "/", keyspace_arn), (
        f"CreateKeyspace answered resourceArn {keyspace_arn!r}"
    )
    created_id = _request_id(created, "CreateKeyspace")

    type_call = ks.create_type(
        keyspaceName=keyspace,
        typeName=udt,
        fieldDefinitions=[{"name": "street", "type": "text"}, {"name": "zip", "type": "int"}],
    )
    ks.create_table(
        keyspaceName=keyspace,
        tableName=table,
        schemaDefinition={
            "allColumns": [{"name": "pk", "type": "text"}, {"name": "note", "type": "text"}],
            "partitionKeys": [{"name": "pk"}],
        },
        capacitySpecification={"throughputMode": "PAY_PER_REQUEST"},
    )
    type_id = _request_id(type_call, "CreateType")
    _wait_table_active(ks, keyspace, table)
    table_arn = ks.get_table(keyspaceName=keyspace, tableName=table)["resourceArn"]
    assert re.fullmatch(
        arn_prefix + re.escape(keyspace) + "/table/" + re.escape(table), table_arn
    ), f"GetTable answered resourceArn {table_arn!r}"

    tag_call = ks.tag_resource(resourceArn=table_arn, tags=[{"key": "tier", "value": "audit"}])
    tag_id = _request_id(tag_call, "TagResource")
    untag_call = ks.untag_resource(resourceArn=table_arn, tags=[{"key": "tier", "value": "audit"}])
    untag_id = _request_id(untag_call, "UntagResource")

    expected = {
        created_id: ("CreateKeyspace", keyspace_arn),
        type_id: ("CreateUdt", None),
        tag_id: ("AlterTable", table_arn),
        untag_id: ("AlterTable", table_arn),
    }
    assert len(expected) == 4, "the four calls did not answer with four distinct request ids"

    left = ctx.time_left()
    left = 1500.0 if left is None else left
    budget_s = max(60.0, min(_DELIVERY_BUDGET_S, left - 300.0))
    deadline = time.monotonic() + budget_s
    pause = 2.0
    events = _history(ct, since)
    while not set(expected) <= set(events):
        missing = sorted(name for rid, (name, _) in expected.items() if rid not in events)
        assert time.monotonic() < deadline, (
            f"after {budget_s:.0f}s event history still lacked the events for {missing}"
        )
        # poll-interval: event history delivery takes minutes; backing off keeps LookupEvents
        # (2 requests per second per account) well under its rate.
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
        events = _history(ct, since)

    for rid, (event_name, arn) in expected.items():
        record = events[rid]
        assert record["eventName"] == event_name, (
            f"a call expected as {event_name} was logged as {record['eventName']!r}"
        )
        assert record["eventSource"] == _SOURCE, f"{event_name}: source {record['eventSource']!r}"
        assert record["readOnly"] is False, f"{event_name} was logged as read-only"
        assert record.get("errorCode") is None, f"{event_name} logged {record.get('errorCode')!r}"
        assert record.get("managementEvent") is True, (
            f"{event_name} managementEvent was {record.get('managementEvent')!r}"
        )
        params = record.get("requestParameters") or {}
        assert params.get("keyspaceName") == keyspace, (
            f"{event_name} named keyspace {params.get('keyspaceName')!r}, expected {keyspace!r}"
        )
        if arn is not None:
            arns = [r.get("ARN") for r in record.get("resources") or []]
            assert arn in arns, f"{event_name} named resources {arns!r}, not {arn!r}"

    alter_tables = {
        rid for rid, r in events.items()
        if r["eventName"] == "AlterTable"
        and (r.get("requestParameters") or {}).get("keyspaceName") == keyspace
    }
    assert alter_tables == {tag_id, untag_id}, (
        f"{len(alter_tables)} AlterTable event(s) named the keyspace; the tag and untag "
        "calls are the only alterations made"
    )
    sdk_named = sorted(
        r["eventName"] for r in events.values()
        if r["eventName"] in ("CreateType", "TagResource", "UntagResource")
        and (r.get("requestParameters") or {}).get("keyspaceName") == keyspace
    )
    assert sdk_named == [], f"calls were also logged under SDK operation names: {sdk_named!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

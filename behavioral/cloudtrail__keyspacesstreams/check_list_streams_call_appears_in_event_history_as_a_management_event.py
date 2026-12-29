"""list-streams-call-appears-in-event-history-as-a-management-event."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-streams-call-appears-in-event-history-as-a-management-event"
GROUP = "audit"
SERVICES = ["cloudtrail", "keyspacesstreams"]

# Event history usually shows a management event within about five minutes; 15 minutes bounds it.
_HISTORY_BUDGET_S = 900


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cql_name(ctx, stem: str) -> str:
    """A unique keyspace or table name: letters, digits and underscores, at most 48 characters."""
    return re.sub(r"[^A-Za-z0-9_]", "_", ctx.unique_name(stem))[:48]


def _drop_table_and_wait(kc, keyspace: str, table: str) -> None:
    kc.delete_table(keyspaceName=keyspace, tableName=table)
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            kc.get_table(keyspaceName=keyspace, tableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"table {keyspace}.{table} still present 180 s after DeleteTable")


def _drop_keyspace(kc, keyspace: str) -> None:
    """Delete the keyspace, waiting out a table delete that still holds it."""
    pause = 1.0
    for attempt in range(10):
        try:
            kc.delete_keyspace(keyspaceName=keyspace)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _cdc_stream_arn(ctx, kc, keyspace: str, table: str) -> str:
    """Poll GetTable until the table is ACTIVE with CDC ENABLED; return its latest stream ARN,
    which must be this table's stream ARN with a millisecond timestamp label."""
    form = (rf"arn:aws[a-z-]*:cassandra:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
            rf":/keyspace/{re.escape(keyspace)}/table/{re.escape(table)}"
            r"/stream/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}")
    last = None
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            last = kc.get_table(keyspaceName=keyspace, tableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            last = None
        if last and last.get("status") == "ACTIVE" and \
                (last.get("cdcSpecification") or {}).get("status") == "ENABLED":
            arn = last.get("latestStreamArn")
            assert isinstance(arn, str) and re.fullmatch(form, arn), (
                "latestStreamArn is not arn:<partition>:cassandra:<region>:<account>:/keyspace/"
                f"<keyspace>/table/<table>/stream/<timestamp> for this table: "
                f"{str(arn).replace(ctx.account, '<account>')!r}"
            )
            return arn
        time.sleep(2)
    raise AssertionError(f"table never reached ACTIVE with CDC ENABLED: {last!r}")


def _history_event(ct, event_name: str, request_id: str, since, budget_s: float) -> dict:
    """The event-history record of ``event_name`` whose requestID is ``request_id``."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        token = None
        while True:
            kwargs = {
                "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": event_name}],
                "StartTime": since,
                "MaxResults": 50,
            }
            if token:
                kwargs["NextToken"] = token
            page = ct.lookup_events(**kwargs)
            for event in page.get("Events", []):
                body = json.loads(event["CloudTrailEvent"])
                if body.get("requestID") == request_id:
                    return body
            token = page.get("NextToken")
            if not token:
                break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no {event_name} event with the call's requestID in event history "
                f"after {budget_s:.0f}s"
            )
        # Event history fills minutes after the call, so the reads back off from 2 s.
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


@tags("axis:happy-path", "cap:c2", "plane:control")
def run(ctx) -> None:
    """A ListStreams call scoped to one table is recorded in CloudTrail event history as a read-only
    management event named ListStreams that names the keyspace and table it asked about.

    Reference: https://docs.aws.amazon.com/keyspaces/latest/devguide/logging-using-cloudtrail.html
    """
    kc = ctx.client("keyspaces")
    kss = ctx.client("keyspacesstreams")
    ct = ctx.client("cloudtrail")
    label = [{"key": "sim2real", "value": CHECK}]

    keyspace = _cql_name(ctx, "sim2real_ctls_ks")
    table = _cql_name(ctx, "sim2real_ctls_tb")
    kc.create_keyspace(keyspaceName=keyspace, tags=label)
    ctx.on_cleanup(_teardown(lambda: _drop_keyspace(kc, keyspace), "ResourceNotFoundException"))
    for attempt in range(10):
        try:
            kc.create_table(
                keyspaceName=keyspace,
                tableName=table,
                schemaDefinition={
                    "allColumns": [{"name": "id", "type": "text"}, {"name": "note", "type": "text"}],
                    "partitionKeys": [{"name": "id"}],
                },
                capacitySpecification={"throughputMode": "PAY_PER_REQUEST"},
                cdcSpecification={"status": "ENABLED", "viewType": "NEW_IMAGE"},
                tags=label,
            )
            break
        except ClientError as exc:
            # A new keyspace can be refused as not found for a few seconds after CreateKeyspace.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(_teardown(lambda: _drop_table_and_wait(kc, keyspace, table),
                             "ResourceNotFoundException"))
    stream_arn = _cdc_stream_arn(ctx, kc, keyspace, table)

    since = datetime.now(timezone.utc) - timedelta(minutes=2)
    listed = kss.list_streams(keyspaceName=keyspace, tableName=table)
    request_id = listed["ResponseMetadata"]["RequestId"]
    arns = [s["streamArn"] for s in listed.get("streams", [])]
    assert arns == [stream_arn], f"ListStreams for the table returned {arns!r}"

    left = ctx.time_left()
    budget = _HISTORY_BUDGET_S if left is None else max(30.0, min(_HISTORY_BUDGET_S, left - 240))
    event = _history_event(ct, "ListStreams", request_id, since, budget)

    shape = {f: event.get(f) for f in ("eventSource", "eventName", "eventType", "eventCategory",
                                       "managementEvent", "readOnly", "errorCode", "awsRegion",
                                       "recipientAccountId")}
    assert shape == {
        "eventSource": "cassandra.amazonaws.com", "eventName": "ListStreams",
        "eventType": "AwsApiCall", "eventCategory": "Management", "managementEvent": True,
        "readOnly": True, "errorCode": None, "awsRegion": ctx.region,
        "recipientAccountId": ctx.account,
    }, f"the ListStreams call was recorded as {shape!r}"
    params = event.get("requestParameters") or {}
    asked = (params.get("keyspaceName"), params.get("tableName"))
    assert asked == (keyspace, table), (
        f"the ListStreams record carries requestParameters {params!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

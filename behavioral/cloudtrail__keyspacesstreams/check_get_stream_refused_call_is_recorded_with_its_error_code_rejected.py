"""get-stream-refused-call-is-recorded-with-its-error-code-rejected."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-stream-refused-call-is-recorded-with-its-error-code-rejected"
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


def _refusal(call) -> dict:
    """The error ``call`` raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"GetStream on a stream that was never created succeeded: {out!r}")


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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A GetStream refused with ResourceNotFoundException is recorded in event history with that
    errorCode and the caller's message, beside an accepted GetStream recorded with no errorCode.

    Reference: https://docs.aws.amazon.com/keyspaces/latest/devguide/logging-using-cloudtrail.html
    """
    kc = ctx.client("keyspaces")
    kss = ctx.client("keyspacesstreams")
    ct = ctx.client("cloudtrail")
    label = [{"key": "sim2real", "value": CHECK}]

    keyspace = _cql_name(ctx, "sim2real_ctgs_ks")
    table = _cql_name(ctx, "sim2real_ctgs_tb")
    kc.create_keyspace(keyspaceName=keyspace, tags=label)
    ctx.on_cleanup(_teardown(lambda: _drop_keyspace(kc, keyspace), "ResourceNotFoundException"))
    for attempt in range(10):
        try:
            kc.create_table(
                keyspaceName=keyspace,
                tableName=table,
                schemaDefinition={
                    "allColumns": [{"name": "sku", "type": "text"}, {"name": "qty", "type": "int"}],
                    "partitionKeys": [{"name": "sku"}],
                },
                capacitySpecification={"throughputMode": "PAY_PER_REQUEST"},
                cdcSpecification={"status": "ENABLED", "viewType": "KEYS_ONLY"},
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
    accepted = kss.get_stream(streamArn=stream_arn)
    assert (accepted["streamArn"], accepted["tableName"]) == (stream_arn, table), (
        f"GetStream of the table's stream answered {accepted['streamArn']!r} for "
        f"{accepted['tableName']!r}"
    )
    # The same stream label under a table name that was never created in this keyspace.
    missing_arn = stream_arn.replace(f"/table/{table}/", f"/table/{table}_absent/")
    assert missing_arn != stream_arn, f"the stream ARN does not name its table: {stream_arn!r}"
    refused = _refusal(lambda: kss.get_stream(streamArn=missing_arn))
    got = (refused["Error"]["Code"], refused["Error"]["Message"])
    assert got == ("ResourceNotFoundException", "Requested resource not found"), (
        f"GetStream of a stream that was never created was refused with {got!r}"
    )

    left = ctx.time_left()
    budget = _HISTORY_BUDGET_S if left is None else max(30.0, min(_HISTORY_BUDGET_S, left - 240))
    good = _history_event(ct, "GetStream", accepted["ResponseMetadata"]["RequestId"], since, budget)
    bad = _history_event(ct, "GetStream", refused["ResponseMetadata"]["RequestId"], since, 300.0)

    fields = ("eventSource", "eventName", "eventCategory", "managementEvent", "readOnly",
              "errorCode", "errorMessage")
    shapes = {
        "accepted": {f: good.get(f) for f in fields},
        "refused": {f: bad.get(f) for f in fields},
    }
    common = {"eventSource": "cassandra.amazonaws.com", "eventName": "GetStream",
              "eventCategory": "Management", "managementEvent": True, "readOnly": True}
    assert shapes == {
        "accepted": {**common, "errorCode": None, "errorMessage": None},
        "refused": {**common, "errorCode": "ResourceNotFoundException", "errorMessage": got[1]},
    }, f"the two GetStream calls were recorded as {shapes!r}"
    named = {
        "accepted": (good.get("requestParameters") or {}).get("streamArn"),
        "refused": (bad.get("requestParameters") or {}).get("streamArn"),
    }
    assert named == {"accepted": stream_arn, "refused": missing_arn}, (
        f"the GetStream records name the streams {named!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

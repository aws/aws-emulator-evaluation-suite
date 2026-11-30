"""kinesis-esm-equals-ignore-case-filter-on-nested-data-matches-any-casing."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-equals-ignore-case-filter-on-nested-data-matches-any-casing"
GROUP = "event-filtering"
SERVICES = ["kinesis", "lambda"]

_COPIER = """\
import base64
import json
import os
import boto3

_out = boto3.client("kinesis")


def handler(event, context):
    rows = [
        {"Data": base64.b64decode(r["kinesis"]["data"]), "PartitionKey": "copy"}
        for r in event["Records"]
    ]
    result = _out.put_records(StreamName=os.environ["COPY_STREAM"], Records=rows)
    if result["FailedRecordCount"]:
        raise RuntimeError(json.dumps(result["Records"]))
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want_s: float) -> float:
    """At most ``want_s``, leaving room in the runner's remaining budget for what follows."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 20.0))


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _stream(ctx, kin, part: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-eicn-{part}-")[:128]
    kin.create_stream(StreamName=name, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
                      Tags={"sim2real": CHECK})

    def delete(n=name) -> None:
        kin.delete_stream(StreamName=n, EnforceConsumerDeletion=True)
        kin.get_waiter("stream_not_exists").wait(
            StreamName=n, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    ctx.on_cleanup(_teardown(delete, "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    arn = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]
    return name, arn


def _exec_role(ctx, read_arn: str, write_arn: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-eicn-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "lambda.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    perms = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": read_arn,
         "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary",
                    "kinesis:GetShardIterator", "kinesis:GetRecords", "kinesis:ListShards"]},
        {"Effect": "Allow", "Resource": "*", "Action": "kinesis:ListStreams"},
        {"Effect": "Allow", "Resource": write_arn, "Action": "kinesis:PutRecords"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="copy", PolicyDocument=json.dumps(perms))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="copy"), "NoSuchEntity"))
    return arn


def _archive(source: str) -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as zf:
        entry = zipfile.ZipInfo("copier.py", date_time=(2024, 1, 1, 0, 0, 0))
        entry.external_attr = 0o644 << 16
        zf.writestr(entry, source)
    return data.getvalue()


def _copier(ctx, lam, role_arn: str, copy_stream: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-eicn-")[:64]
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="copier.handler",
                Role=role_arn, Code={"ZipFile": _archive(_COPIER)}, Timeout=15, MemorySize=128,
                Environment={"Variables": {"COPY_STREAM": copy_stream}}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A fresh role is refused until Lambda can assume it.
            if _code(exc) != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _delete_mapping(ctx, lam, uuid: str) -> None:
    """Delete the mapping and poll its read until not-found."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if _code(exc) != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _cap(ctx, 120.0)
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if _code(exc) == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the mapping remained readable after it was deleted")
        time.sleep(2)


def _copies(ctx, kin, stream: str, final_id: str) -> list[dict]:
    """The copy stream's records from its start, once ``final_id`` is among them and none remain."""
    shard_id = kin.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    cursor = kin.get_shard_iterator(StreamName=stream, ShardId=shard_id,
                                    ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    copies: list[dict] = []
    deadline = time.monotonic() + _cap(ctx, 180.0)
    while True:
        batch = kin.get_records(ShardIterator=cursor, Limit=100)
        copies.extend(json.loads(r["Data"]) for r in batch["Records"])
        cursor = batch["NextShardIterator"]
        finished = any(c.get("id") == final_id for c in copies)
        if finished and not batch["Records"] and batch["MillisBehindLatest"] == 0:
            return copies
        if time.monotonic() > deadline:
            raise AssertionError(
                f"copies so far {[c.get('id') for c in copies]!r} never included {final_id!r}"
            )
        time.sleep(1)


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Kinesis mapping filter using equals-ignore-case on a nested data field passes the value in
    any letter casing, and never a longer or shorter value, the same key at another depth or a
    value of another JSON type.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-kinesis-filtering.html
    """
    kin = ctx.client("kinesis")
    lam = ctx.client("lambda")

    src_name, src_arn = _stream(ctx, kin, "in")
    copy_name, copy_arn = _stream(ctx, kin, "copy")
    role_arn = _exec_role(ctx, src_arn, copy_arn)
    fn = _copier(ctx, lam, role_arn, copy_name)

    pattern = {"data": {"order": {"status": [{"equals-ignore-case": "Shipped"}]}}}
    uuid = None
    for attempt in range(10):
        try:
            uuid = lam.create_event_source_mapping(
                EventSourceArn=src_arn, FunctionName=fn, StartingPosition="TRIM_HORIZON",
                BatchSize=10, Enabled=True,
                FilterCriteria={"Filters": [{"Pattern": json.dumps(pattern)}]},
            )["UUID"]
            break
        except ClientError as exc:
            # Lambda checks the role's stream access, which may still be propagating.
            if _code(exc) != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda u=uuid: _delete_mapping(ctx, lam, u))
    deadline = time.monotonic() + _cap(ctx, 150.0)
    while True:
        state = lam.get_event_source_mapping(UUID=uuid)["State"]
        if state == "Enabled":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the mapping never left {state!r} for Enabled")
        time.sleep(2)

    matches = {"m-lower": "shipped", "m-upper": "SHIPPED", "m-title": "Shipped", "m-odd": "sHIPpED"}
    misses = {"x-longer": "shipped2", "x-shorter": "shipp", "x-prefixed": "unshipped",
              "x-other": "pending"}
    events = [{"id": i, "order": {"status": v}} for i, v in {**matches, **misses}.items()]
    events.append({"id": "x-shallow", "status": "shipped", "order": {"total": 3}})
    events.append({"id": "x-number", "order": {"status": 7}})
    # Records on one shard reach the function in order: once this matching record is copied,
    # every record put before it has already been filtered.
    events.append({"id": "m-final", "order": {"status": "SHIPPED"}})
    for n, body in enumerate(events):
        kin.put_record(StreamName=src_name, Data=json.dumps(body).encode(), PartitionKey=f"k{n}")

    copied = _copies(ctx, kin, copy_name, "m-final")
    ids = sorted(c["id"] for c in copied)
    expected = sorted([*matches, "m-final"])
    assert ids == expected, f"the function copied {ids!r}; the filter should pass {expected!r}"
    for c in copied:
        if c["id"] in matches:
            assert c["order"]["status"] == matches[c["id"]], (
                f"{c['id']!r} was copied with status {c['order']['status']!r}, "
                f"not {matches[c['id']]!r}"
            )

    _delete_mapping(ctx, lam, uuid)
    try:
        lam.update_event_source_mapping(UUID=uuid, Enabled=False)
    except ClientError as exc:
        got = (_code(exc), exc.response["Error"]["Message"])
    else:
        raise AssertionError("updating the deleted mapping succeeded")
    want = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert got == want, f"updating the deleted mapping answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

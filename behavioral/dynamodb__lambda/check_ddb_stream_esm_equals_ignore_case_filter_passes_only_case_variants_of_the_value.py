"""ddb-stream-esm-equals-ignore-case-filter-passes-only-case-variants-of-the-value."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ddb-stream-esm-equals-ignore-case-filter-passes-only-case-variants-of-the-value"
GROUP = "event-filtering"
SERVICES = ["dynamodb", "lambda"]

# Successive images of one item, so the stream keeps their order: (label, color).
_WRITES = [
    ("hit-upper", "BLUE"),
    ("miss-longer", "bluegreen"),
    ("hit-mixed", "bLuE"),
    ("miss-near", "blu"),
    ("miss-padded", " blue"),
    ("hit-last", "blue"),
]
_EXPECTED = {"hit-upper", "hit-mixed", "hit-last"}

_HANDLER = """
import os
import boto3

_ddb = boto3.client("dynamodb")


def handler(event, context):
    for record in event["Records"]:
        label = record["dynamodb"]["NewImage"]["label"]["S"]
        _ddb.put_item(TableName=os.environ["REPORT_TABLE"], Item={"label": {"S": label}})
    return len(event["Records"])
"""


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _table(ctx, ddb, prefix: str, key: str, **extra) -> dict:
    """An on-demand table keyed by string ``key``, deleted at cleanup; returns its description."""
    name = ctx.unique_name(prefix)
    ddb.create_table(TableName=name, BillingMode="PAY_PER_REQUEST",
                     AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": key, "KeyType": "HASH"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}], **extra)
    ctx.on_cleanup(_teardown(lambda n=name: ddb.delete_table(TableName=n), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return ddb.describe_table(TableName=name)["Table"]


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _delete_mapping(lam, uuid: str) -> None:
    """Delete the mapping and wait until it is gone, so its stream and role outlive it."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("event source mapping still present 120 s after its delete")


def _retry_role(call, attempts: int = 10):
    """Run ``call`` through IAM propagation of a fresh role; only InvalidParameterValue retries."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == attempts - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    raise AssertionError("unreachable")


def _reported(ddb, table: str) -> set[str]:
    labels: set[str] = set()
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        labels.update(item["label"]["S"] for item in page["Items"])
    return labels


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A DynamoDB stream mapping filter {"equals-ignore-case": "blue"} on a NewImage string invokes
    the function for every case variant of "blue" and for nothing longer, shorter or padded.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    """
    ddb = ctx.client("dynamodb")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    report = _table(ctx, ddb, "sim2real-xsvc-eic-rep-", "label")
    source = _table(ctx, ddb, "sim2real-xsvc-eic-src-", "id",
                    StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_IMAGE"})
    stream_arn = source["LatestStreamArn"]

    role = ctx.unique_name("sim2real-xsvc-eic-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="stream-access", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": stream_arn,
             "Action": ["dynamodb:DescribeStream", "dynamodb:GetRecords", "dynamodb:GetShardIterator"]},
            {"Effect": "Allow", "Resource": "*", "Action": "dynamodb:ListStreams"},
            {"Effect": "Allow", "Resource": report["TableArn"], "Action": "dynamodb:PutItem"}]}))

    fn = ctx.unique_name("sim2real-xsvc-eic-fn-")
    _retry_role(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Handler="app.handler", Role=role_arn,
        Code={"ZipFile": _zip(_HANDLER)}, Timeout=30, MemorySize=128,
        Environment={"Variables": {"REPORT_TABLE": report["TableName"]}}, Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pattern = {"dynamodb": {"NewImage": {"color": {"S": [{"equals-ignore-case": "blue"}]}}}}
    mapping = _retry_role(lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=stream_arn, StartingPosition="TRIM_HORIZON", BatchSize=10,
        FilterCriteria={"Filters": [{"Pattern": json.dumps(pattern)}]}, Tags={"sim2real": CHECK}))
    uuid = mapping["UUID"]
    ctx.on_cleanup(lambda: _delete_mapping(lam, uuid))

    deadline = time.monotonic() + 180
    while True:
        state = lam.get_event_source_mapping(UUID=uuid)["State"]
        if state == "Enabled":
            break
        assert time.monotonic() < deadline, f"mapping state stayed {state!r}, expected 'Enabled'"
        time.sleep(2)

    # Records of one item keep their write order, so the last matching image arriving proves
    # every earlier image has been evaluated.
    for label, color in _WRITES:
        ddb.put_item(TableName=source["TableName"],
                     Item={"id": {"S": "palette"}, "label": {"S": label}, "color": {"S": color}})

    deadline = time.monotonic() + 240
    delay = 1.0
    while True:
        seen = _reported(ddb, report["TableName"])
        if "hit-last" in seen:
            break
        assert time.monotonic() < deadline, (
            f"the last matching image never reached the function; it saw {sorted(seen)!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 5.0)

    assert seen == _EXPECTED, (
        f"the function saw {sorted(seen)!r}; expected exactly {sorted(_EXPECTED)!r} "
        f"(leaked: {sorted(seen - _EXPECTED)!r}, missing: {sorted(_EXPECTED - seen)!r})")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

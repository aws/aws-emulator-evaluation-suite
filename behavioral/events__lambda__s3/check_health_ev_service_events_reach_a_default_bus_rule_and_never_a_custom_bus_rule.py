"""health-ev-service-events-reach-a-default-bus-rule-and-never-a-custom-bus-rule."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "health-ev-service-events-reach-a-default-bus-rule-and-never-a-custom-bus-rule"
GROUP = "health-export-delivery"
SERVICES = ["events", "lambda", "s3"]

#: S3 documents that enabling EventBridge delivery on a bucket can take minutes to take effect, so
#: the probe object is re-written until the default-bus rule observes it.
_S3_DELIVERY_DEADLINE_S = 300.0
_CONTROL_DEADLINE_S = 180.0

#: A publishable source carrying the same `Object Created` shape; `aws.` sources cannot be published.
_PROXY_SOURCE = "sim2real.s3.proxy"
_PROBE_KEY = "incoming/health-export.csv"
_CONTROL_KEY = "incoming/custom-bus-control.csv"

#: Writes each delivered (transformed) event to the sink bucket under deliveries/<via>/.
_HANDLER_SRC = """import json
import os
import uuid

import boto3

s3 = boto3.client("s3")
SINK = os.environ["SINK_BUCKET"]


def handler(event, context):
    key = f"deliveries/{event['via']}/{uuid.uuid4()}.json"
    s3.put_object(Bucket=SINK, Key=key, Body=json.dumps(event), ContentType="application/json")
    return {"key": key}
"""


def _zipped(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("lambda_function.py", source)
    return buf.getvalue()


def _deliveries(s3, sink: str, via: str) -> list[dict]:
    """Every delivery the function recorded for one bus, read back from the sink bucket."""
    out: list[dict] = []
    for page in s3.get_paginator("list_objects_v2").paginate(
            Bucket=sink, Prefix=f"deliveries/{via}/"):
        for obj in page.get("Contents") or []:
            body = s3.get_object(Bucket=sink, Key=obj["Key"])["Body"].read()
            out.append(json.loads(body.decode("utf-8")))
    return out


def _bucket(ctx, s3, prefix: str) -> str:
    """A tagged bucket whose cleanup empties and deletes it."""
    name = ctx.unique_name(prefix)

    def _drop() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                batch = [{"Key": obj["Key"]} for obj in page.get("Contents") or []]
                if batch:
                    s3.delete_objects(Bucket=name, Delete={"Objects": batch, "Quiet": True})
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("NoSuchBucket", "404"):
                raise

    ctx.on_cleanup(_drop)
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":  # S3's region-pinned default; it rejects a LocationConstraint
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _function(ctx, *, sink: str) -> str:
    """The recorder Lambda and its execution role; returns the function ARN."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-scn-hev-role-")

    def _drop_role() -> None:
        try:
            for policy in iam.list_role_policies(RoleName=role_name)["PolicyNames"]:
                iam.delete_role_policy(RoleName=role_name, PolicyName=policy)
            iam.delete_role(RoleName=role_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop_role)
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="sim2real-record",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{sink}/*"},
                {"Effect": "Allow",
                 "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                 "Resource": "*"},
            ],
        }),
    )

    function_name = ctx.unique_name("sim2real-scn-hev-fn-")
    log_group = f"/aws/lambda/{function_name}"

    def _reap_log_group() -> None:
        """Delete the Lambda log group until it stays absent for three consecutive polls."""
        absent_streak = 0
        for _ in range(14):
            found = logs.describe_log_groups(logGroupNamePrefix=log_group)["logGroups"]
            if any(g["logGroupName"] == log_group for g in found):
                absent_streak = 0
                try:
                    logs.delete_log_group(logGroupName=log_group)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
            else:
                absent_streak += 1
                if absent_streak >= 3:
                    return
            time.sleep(5.0)
        raise RuntimeError(f"log group {log_group} kept reappearing after 14 reap rounds")

    def _drop_function() -> None:
        try:
            lam.delete_function(FunctionName=function_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_reap_log_group)  # registered before the function -> pops after its delete
    ctx.on_cleanup(_drop_function)

    # A fresh role is not immediately assumable by Lambda; retry until IAM propagates.
    deadline = time.monotonic() + 120.0
    while True:
        try:
            lam.create_function(
                FunctionName=function_name, Runtime="python3.12", Role=role_arn,
                Handler="lambda_function.handler", Code={"ZipFile": _zipped(_HANDLER_SRC)},
                Environment={"Variables": {"SINK_BUCKET": sink}}, Timeout=30,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "InvalidParameterValueException"
                    or time.monotonic() > deadline):
                raise
            time.sleep(5.0)

    state = None
    deadline = time.monotonic() + 120.0
    while time.monotonic() < deadline:
        state = lam.get_function_configuration(FunctionName=function_name)["State"]
        if state in ("Active", "Failed"):
            break
        time.sleep(3.0)
    assert state == "Active", f"the recorder Lambda settled at {state!r}, expected Active"
    return lam.get_function_configuration(FunctionName=function_name)["FunctionArn"]


def _wire_rule(ctx, *, bus: str | None, via: str, pattern: dict, function_arn: str) -> None:
    """A rule on `bus` (None = default) whose target labels each delivery with `via`."""
    ev = ctx.client("events")
    lam = ctx.client("lambda")
    on_bus = {"EventBusName": bus} if bus else {}
    rule = ctx.unique_name(f"sim2real-scn-hev-{via}-")

    def _drop_rule() -> None:
        try:
            ids = [t["Id"] for t in ev.list_targets_by_rule(Rule=rule, **on_bus).get("Targets", [])]
            if ids:
                ev.remove_targets(Rule=rule, Ids=ids, **on_bus)
            ev.delete_rule(Name=rule, **on_bus)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop_rule)
    rule_arn = ev.put_rule(
        Name=rule, State="ENABLED", EventPattern=json.dumps(pattern),
        Tags=[{"Key": "sim2real", "Value": CHECK}], **on_bus,
    )["RuleArn"]
    lam.add_permission(
        FunctionName=function_arn, StatementId=f"eventbridge-{via}",
        Action="lambda:InvokeFunction", Principal="events.amazonaws.com", SourceArn=rule_arn,
    )
    ev.put_targets(Rule=rule, Targets=[{
        "Id": "recorder",
        "Arn": function_arn,
        "InputTransformer": {
            "InputPathsMap": {"source": "$.source", "key": "$.detail.object.key"},
            "InputTemplate": '{"via": "' + via + '", "source": <source>, "key": <key>}',
        },
    }], **on_bus)


def _poll(fn, predicate, *, deadline_s: float, description: str, step=None) -> list[dict]:
    """Poll fn() until predicate holds, running step() each round; raises on the deadline."""
    deadline = time.monotonic() + deadline_s
    last: list[dict] = []
    while time.monotonic() < deadline:
        if step is not None:
            step()
        for _ in range(4):
            last = fn()
            if predicate(last):
                return last
            time.sleep(3.0)
    raise AssertionError(f"{description} not observed within {deadline_s}s; saw {last!r}")


@tags("axis:negative-delivery", "concern:eventing", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An S3 `Object Created` service event reaches a default-bus rule's Lambda, while the identical
    rule on a custom bus, proven live by a published control, never receives it.
    """
    s3 = ctx.client("s3")
    ev = ctx.client("events")
    ctx.verify_account_safety()

    source_bucket = _bucket(ctx, s3, "sim2real-scn-hev-src-")
    sink = _bucket(ctx, s3, "sim2real-scn-hev-sink-")
    s3.put_bucket_notification_configuration(
        Bucket=source_bucket, NotificationConfiguration={"EventBridgeConfiguration": {}})
    function_arn = _function(ctx, sink=sink)

    bus = ctx.unique_name("sim2real-scn-hev-bus-")

    def _drop_bus() -> None:
        try:
            ev.delete_event_bus(Name=bus)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop_bus)
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])

    pattern = {
        "source": ["aws.s3", _PROXY_SOURCE],
        "detail-type": ["Object Created"],
        "detail": {"bucket": {"name": [source_bucket]}},
    }
    _wire_rule(ctx, bus=None, via="default", pattern=pattern, function_arn=function_arn)
    _wire_rule(ctx, bus=bus, via="custom", pattern=pattern, function_arn=function_arn)

    # The service event: re-written until the default-bus rule has delivered it.
    def _write_probe() -> None:
        s3.put_object(Bucket=source_bucket, Key=_PROBE_KEY, Body=b"service,eventTypeCode\n")

    default = _poll(
        lambda: _deliveries(s3, sink, "default"),
        lambda got: any(d["source"] == "aws.s3" for d in got),
        deadline_s=_S3_DELIVERY_DEADLINE_S, step=_write_probe,
        description="the S3 Object Created event reaching the default-bus rule",
    )
    assert all(d == {"via": "default", "source": "aws.s3", "key": _PROBE_KEY} for d in default), (
        f"the default-bus rule delivered {default!r}; only the S3 event for {_PROBE_KEY!r} was due"
    )

    # Positive control: the custom-bus rule and its target deliver an event published to that bus.
    published = ev.put_events(Entries=[{
        "EventBusName": bus, "Source": _PROXY_SOURCE, "DetailType": "Object Created",
        "Detail": json.dumps({"bucket": {"name": source_bucket}, "object": {"key": _CONTROL_KEY}}),
    }])
    assert published["FailedEntryCount"] == 0, f"PutEvents refused the control: {published!r}"
    custom = _poll(
        lambda: _deliveries(s3, sink, "custom"),
        lambda got: any(d["source"] == _PROXY_SOURCE for d in got),
        deadline_s=_CONTROL_DEADLINE_S,
        description="the published control reaching the custom-bus rule",
    )

    # The service event went to the default bus only, and the custom-bus event stayed on its bus.
    # Delivery is at least once, so the control may be recorded more than once; every delivery is it.
    assert custom and all(
        d == {"via": "custom", "source": _PROXY_SOURCE, "key": _CONTROL_KEY} for d in custom
    ), (
        f"the custom-bus rule delivered {custom!r}; AWS sends S3 service events to the default bus "
        f"only, so every delivery is the published control"
    )
    leaked = [d for d in _deliveries(s3, sink, "default") if d["source"] == _PROXY_SOURCE]
    assert leaked == [], f"the control published to the custom bus reached the default bus: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""health-ev-target-upsert-replaces-input-path-with-constant-input-for-later-deliveries."""

from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "health-ev-target-upsert-replaces-input-path-with-constant-input-for-later-deliveries"
GROUP = "health-export-target-update"
SERVICES = ["events", "lambda", "s3"]

#: Tail allowance for one PutEvents -> rule -> Lambda -> S3 delivery.
_DELIVERY_DEADLINE_S = 180.0

#: A source PutEvents accepts from a caller; the reserved `aws.` prefix is refused per entry.
_SOURCE = "sim2real.health.proxy"
_DETAIL_TYPE = "AWS Health Event"

#: The exporter records exactly what EventBridge handed it, so the bucket shows the delivered payload.
_HANDLER_SRC = """import json
import os
import uuid

import boto3

s3 = boto3.client("s3")
BUCKET = os.environ["BUCKET_NAME"]


def handler(event, context):
    key = f"health-events/{uuid.uuid4()}.json"
    s3.put_object(Bucket=BUCKET, Key=key, Body=json.dumps(event),
                  ContentType="application/json")
    return {"key": key}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise otherwise."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _health_detail(ctx, **overrides) -> dict:
    """The `detail` of an AWS Health event, as the AWS Health user guide documents it."""
    detail = {
        "eventArn": f"arn:aws:health:{ctx.region}::event/EC2/AWS_EC2_OPERATIONAL_ISSUE/"
                    f"{uuid.uuid4().hex[:12]}",
        "service": "EC2",
        "eventTypeCode": "AWS_EC2_OPERATIONAL_ISSUE",
        "eventTypeCategory": "issue",
        "eventScopeCode": "PUBLIC",
        "statusCode": "open",
        "eventDescription": [{"language": "en_US", "latestDescription": "operational issue"}],
    }
    detail.update(overrides)
    return detail


def _zipped(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("lambda_function.py", source)
    return buf.getvalue()


def _bodies(s3, bucket: str) -> list:
    """Every delivered payload in the export bucket, parsed, in key order."""
    out = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents") or []:
            body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
            out.append(json.loads(body))
    return out


def _poll_bodies(s3, bucket: str, predicate, *, description: str) -> list:
    """Bounded poll of the bucket until ``predicate(bodies)`` holds; raises on timeout."""
    deadline = time.monotonic() + _DELIVERY_DEADLINE_S
    last: list = []
    while time.monotonic() < deadline:
        last = _bodies(s3, bucket)
        if predicate(last):
            return last
        time.sleep(3.0)
    raise AssertionError(f"{description} not met within {_DELIVERY_DEADLINE_S}s; bodies were {last!r}")


def _pipeline(ctx) -> dict:
    """Export bucket, execution role, exporter Lambda and custom bus; every cleanup registered first."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    ev = ctx.client("events")
    logs = ctx.client("logs")
    ctx.verify_account_safety()

    bucket = ctx.unique_name("sim2real-scn-hev-bkt-")

    def _drop_bucket() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            batch = [{"Key": obj["Key"]} for obj in page.get("Contents") or []]
            if batch:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(_drop_bucket, "NoSuchBucket"))
    create_bucket_kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # S3's default region refuses an explicit LocationConstraint
        create_bucket_kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_bucket_kwargs)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role_name = ctx.unique_name("sim2real-scn-hev-role-")

    def _drop_role() -> None:
        for policy in iam.list_role_policies(RoleName=role_name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role_name, PolicyName=policy)
        iam.delete_role(RoleName=role_name)

    ctx.on_cleanup(_teardown(_drop_role, "NoSuchEntity"))
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="sim2real-export",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "s3:PutObject",
                 "Resource": f"arn:aws:s3:::{bucket}/*"},
                {"Effect": "Allow",
                 "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                 "Resource": "*"},
            ],
        }),
    )

    function_name = ctx.unique_name("sim2real-scn-hev-fn-")
    # Registered before the function, so it runs after the delete: the group outlives the function.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{function_name}"))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=function_name),
                             "ResourceNotFoundException"))

    # A fresh role is not assumable by Lambda at once; CreateFunction refuses it until it is.
    deadline = time.monotonic() + 120.0
    while True:
        try:
            lam.create_function(
                FunctionName=function_name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="lambda_function.handler",
                Code={"ZipFile": _zipped(_HANDLER_SRC)},
                Environment={"Variables": {"BUCKET_NAME": bucket}},
                Timeout=30,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "InvalidParameterValueException" or time.monotonic() > deadline:
                raise
            time.sleep(5.0)

    state = None
    deadline = time.monotonic() + 120.0
    while time.monotonic() < deadline:
        state = lam.get_function_configuration(FunctionName=function_name)["State"]
        if state in ("Active", "Failed"):
            break
        time.sleep(3.0)
    assert state == "Active", f"the exporter Lambda settled at {state!r}, expected Active"
    function_arn = lam.get_function_configuration(FunctionName=function_name)["FunctionArn"]

    bus = ctx.unique_name("sim2real-scn-hev-bus-")
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    return {"bucket": bucket, "function": function_name, "function_arn": function_arn, "bus": bus}


def _rule(ctx, pipeline: dict, *, pattern: dict, target: dict, permit_arn=True,
          name: str | None = None) -> dict:
    """A rule on the pipeline's bus targeting the exporter; ``permit_arn`` True grants its own ARN."""
    ev = ctx.client("events")
    lam = ctx.client("lambda")
    bus = pipeline["bus"]
    name = name or ctx.unique_name("sim2real-scn-hev-rule-")

    def _drop_rule() -> None:
        ids = [t["Id"] for t in ev.list_targets_by_rule(Rule=name, EventBusName=bus)["Targets"]]
        if ids:
            ev.remove_targets(Rule=name, EventBusName=bus, Ids=ids)
        ev.delete_rule(Name=name, EventBusName=bus)

    ctx.on_cleanup(_teardown(_drop_rule, "ResourceNotFoundException"))
    rule_arn = ev.put_rule(
        Name=name, EventBusName=bus, State="ENABLED", EventPattern=json.dumps(pattern),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    if permit_arn:
        lam.add_permission(
            FunctionName=pipeline["function"],
            StatementId=f"events-{name[-12:]}",
            Action="lambda:InvokeFunction",
            Principal="events.amazonaws.com",
            SourceArn=rule_arn if permit_arn is True else permit_arn,
        )
    attached = ev.put_targets(Rule=name, EventBusName=bus,
                              Targets=[dict({"Arn": pipeline["function_arn"]}, **target)])
    assert attached["FailedEntryCount"] == 0, f"PutTargets refused the target: {attached!r}"
    return {"name": name, "arn": rule_arn}


def _publish(ev, bus: str, detail: dict, *, source: str = _SOURCE) -> str:
    """One PutEvents entry onto the bus, asserted accepted; returns its EventId."""
    response = ev.put_events(Entries=[{
        "EventBusName": bus, "Source": source, "DetailType": _DETAIL_TYPE,
        "Detail": json.dumps(detail),
    }])
    assert response["FailedEntryCount"] == 0, f"PutEvents refused the entry: {response['Entries']!r}"
    return response["Entries"][0]["EventId"]


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 30.0,
                poll_s: float = 5.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    window = max(floor_s, factor * latency_s)
    deadline = time.monotonic() + window
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(poll_s)


@tags("axis:happy-path", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutTargets on an existing target Id replaces its InputPath with a constant Input: listing
    shows one target carrying only Input, and once converged every later event delivers the constant.
    """
    ev = ctx.client("events")
    s3 = ctx.client("s3")
    pipeline = _pipeline(ctx)
    bus = pipeline["bus"]
    rule = _rule(ctx, pipeline, pattern={"source": [_SOURCE]},
                 target={"Id": "lambda-exporter", "InputPath": "$.detail"})

    first = _health_detail(ctx)
    _publish(ev, bus, first)
    bodies = _poll_bodies(s3, pipeline["bucket"], lambda b: len(b) >= 1,
                          description="the InputPath target delivering the first event")
    assert bodies == [first], (
        f"the InputPath $.detail target delivered {bodies!r}, expected exactly the detail {first!r}"
    )

    constant = {"exporter": "constant-input", "marker": uuid.uuid4().hex}
    upsert = ev.put_targets(Rule=rule["name"], EventBusName=bus, Targets=[{
        "Id": "lambda-exporter", "Arn": pipeline["function_arn"], "Input": json.dumps(constant)}])
    assert upsert["FailedEntryCount"] == 0, f"the same-Id PutTargets was refused: {upsert!r}"
    listed = ev.list_targets_by_rule(Rule=rule["name"], EventBusName=bus)["Targets"]
    assert [(t["Id"], t["Arn"]) for t in listed] == [("lambda-exporter", pipeline["function_arn"])], (
        f"the same-Id upsert left targets {listed!r}; it must replace the one target, not add one"
    )
    assert json.loads(listed[0]["Input"]) == constant and "InputPath" not in listed[0], (
        f"the upserted target lists as {listed[0]!r}; expected Input {constant!r} and no InputPath"
    )

    # The update converges: keep publishing until a delivery carries the constant.
    published = [first]
    deadline = time.monotonic() + _DELIVERY_DEADLINE_S
    while True:
        detail = _health_detail(ctx)
        published.append(detail)
        _publish(ev, bus, detail)
        time.sleep(5.0)
        bodies = _bodies(s3, pipeline["bucket"])
        if constant in bodies:
            break
        assert time.monotonic() < deadline, (
            f"no delivery carried the upserted constant Input within {_DELIVERY_DEADLINE_S}s: {bodies!r}"
        )
    strays = [b for b in bodies if b != constant and b not in published]
    assert strays == [], f"deliveries that are neither a published detail nor the constant: {strays!r}"

    # After convergence an event is delivered as the constant, never as its own detail.
    before = bodies.count(constant)
    last = _health_detail(ctx)
    _publish(ev, bus, last)
    bodies = _poll_bodies(s3, pipeline["bucket"], lambda b: b.count(constant) > before,
                          description="the converged target delivering the constant again")
    assert last not in bodies, (
        f"an event published after convergence was delivered as its detail {last!r}, not the constant"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

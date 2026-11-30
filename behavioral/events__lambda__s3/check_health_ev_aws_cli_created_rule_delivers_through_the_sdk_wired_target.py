"""health-ev-aws-cli-created-rule-delivers-through-the-sdk-wired-target."""

from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "health-ev-aws-cli-created-rule-delivers-through-the-sdk-wired-target"
GROUP = "health-export-cli-sdk-delivery"
SERVICES = ["events", "lambda", "s3"]

#: Delivery normally lands in S3 within seconds; 180 s is the tail allowance.
_DELIVERY_DEADLINE_S = 180.0

#: `aws.health` cannot be published: PutEvents refuses any Source with the reserved `aws.` prefix
#: (per entry, HTTP 200, NotAuthorizedForSourceException), so a publishable proxy source is used.
_PROXY_SOURCE = "sim2real.health.proxy"

#: Exports only `event["detail"]` to S3 and refuses a detail with no `eventArn`.
_HANDLER_SRC = """import json
import os
import uuid

import boto3

s3 = boto3.client("s3")
BUCKET = os.environ["BUCKET_NAME"]


def handler(event, context):
    detail = event.get("detail")
    if not isinstance(detail, dict) or "eventArn" not in detail:
        raise ValueError("not a health-shaped detail: eventArn is required")
    key = f"health-events/{uuid.uuid4()}.json"
    s3.put_object(Bucket=BUCKET, Key=key, Body=json.dumps(detail),
                  ContentType="application/json")
    return {"statusCode": 200, "key": key}
"""


def _health_detail() -> dict:
    """The `detail` of a real `aws.health` event, as the AWS Health user guide documents it."""
    return {
        "eventArn": "arn:aws:health:us-east-1::event/EC2/AWS_EC2_OPERATIONAL_ISSUE/EXAMPLE1",
        "service": "EC2",
        "eventTypeCode": "AWS_EC2_OPERATIONAL_ISSUE",
        "eventTypeCategory": "issue",
        "eventScopeCode": "PUBLIC",
        "statusCode": "open",
        "eventDescription": [{"language": "en_US", "latestDescription": "operational issue"}],
    }


def _zipped(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("lambda_function.py", source)
    return buf.getvalue()


def _keys(s3, bucket: str) -> list[str]:
    """Every key in the export bucket, paginated — the far end of the chain."""
    out: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        out.extend(obj["Key"] for obj in page.get("Contents") or [])
    return sorted(out)


def _poll_keys(s3, bucket: str, predicate, *, deadline_s: float = _DELIVERY_DEADLINE_S,
               description: str = "delivery") -> list[str]:
    deadline = time.monotonic() + deadline_s
    last: list[str] = []
    while time.monotonic() < deadline:
        last = _keys(s3, bucket)
        if predicate(last):
            return last
        time.sleep(3.0)
    raise AssertionError(f"{description} not met within {deadline_s}s; keys were {last!r}")


def _pipeline(ctx, *, pattern: dict, permit: bool = True) -> dict:
    """Provision export bucket, execution role, exporter Lambda, custom bus, rule, invoke permission
    and target, registering each cleanup before the work it undoes."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    ev = ctx.client("events")
    logs = ctx.client("logs")
    ctx.verify_account_safety()

    bucket = ctx.unique_name("sim2real-scn-hev-bkt-")

    def _drop_bucket() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                batch = [{"Key": obj["Key"]} for obj in page.get("Contents") or []]
                if batch:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("NoSuchBucket", "404"):
                raise

    ctx.on_cleanup(_drop_bucket)
    create_bucket_kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 is S3's default region; it rejects a LocationConstraint
        create_bucket_kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_bucket_kwargs)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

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
    log_group = f"/aws/lambda/{function_name}"

    def _reap_log_group() -> None:
        """Delete the Lambda log group until it stays absent for three consecutive polls.

        `delete_function` leaves `/aws/lambda/<fn>`, and a late-flushed stream can recreate it.
        """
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

    # A fresh role is not immediately assumable by Lambda: create_function fails
    # InvalidParameterValueException until IAM propagates.
    deadline = time.monotonic() + 120.0
    last_error = None
    while True:
        try:
            created_fn = lam.create_function(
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
            last_error = exc.response["Error"]["Code"]
            if last_error != "InvalidParameterValueException" or time.monotonic() > deadline:
                raise
            time.sleep(5.0)
    assert created_fn["FunctionName"] == function_name, (
        f"create_function answered for {created_fn['FunctionName']!r}, asked for {function_name!r}"
    )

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

    def _drop_bus() -> None:
        try:
            ev.delete_event_bus(Name=bus)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop_bus)
    bus_arn = ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])["EventBusArn"]

    rule = ctx.unique_name("sim2real-scn-hev-rule-")

    def _drop_rule() -> None:
        try:
            ids = [t["Id"] for t in ev.list_targets_by_rule(
                Rule=rule, EventBusName=bus).get("Targets", [])]
            if ids:
                ev.remove_targets(Rule=rule, EventBusName=bus, Ids=ids)
            ev.delete_rule(Name=rule, EventBusName=bus)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop_rule)
    rule_arn = ev.put_rule(
        Name=rule, EventBusName=bus, State="ENABLED", EventPattern=json.dumps(pattern),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    if permit:
        lam.add_permission(
            FunctionName=function_name,
            StatementId="eventbridge-health-events",
            Action="lambda:InvokeFunction",
            Principal="events.amazonaws.com",
            SourceArn=rule_arn,
        )
    ev.put_targets(
        Rule=rule, EventBusName=bus,
        Targets=[{"Id": "lambda-exporter", "Arn": function_arn}],
    )
    return {
        "bucket": bucket, "role_name": role_name, "role_arn": role_arn,
        "function": function_name, "function_arn": function_arn, "log_group": log_group,
        "bus": bus, "bus_arn": bus_arn, "rule": rule, "rule_arn": rule_arn,
    }


def _publish(ev, bus: str, *, source: str = _PROXY_SOURCE,
             detail_type: str = "AWS Health Event", detail: dict | None = None) -> dict:
    """One PutEvents entry onto the custom bus, asserted accepted.

    PutEvents reports a per-entry refusal as HTTP 200 with a non-zero FailedEntryCount, never as a
    raise, so an unchecked call silently delivers nothing.
    """
    response = ev.put_events(Entries=[{
        "EventBusName": bus,
        "Source": source,
        "DetailType": detail_type,
        "Detail": json.dumps(detail if detail is not None else _health_detail()),
    }])
    assert response["FailedEntryCount"] == 0, (
        f"PutEvents refused the entry: {response['Entries']!r}"
    )
    assert response["Entries"][0].get("EventId"), (
        f"PutEvents accepted the entry without an EventId: {response['Entries']!r}"
    )
    return response


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises when the call unexpectedly SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _unused_token() -> str:
    return uuid.uuid4().hex[:8]


@tags("axis:happy-path", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A rule created with `aws events put-rule` returns the bus-qualified ARN DescribeRule reports,
    and once wired and permitted through the SDK it delivers a matching event to S3.
    """
    import shutil
    import subprocess

    ev = ctx.client("events")
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")

    require_tools("aws")
    aws = shutil.which("aws")

    # Provision the pipeline, then replace its rule with a CLI-created one on the same bus.
    pipeline = _pipeline(ctx, pattern={"source": ["sim2real.health.unused"]})
    cli_source = f"sim2real.health.cli.{_unused_token()}"
    cli_rule = ctx.unique_name("sim2real-scn-hev-cli-")

    def _drop_cli_rule() -> None:
        try:
            ids = [t["Id"] for t in ev.list_targets_by_rule(
                Rule=cli_rule, EventBusName=pipeline["bus"]).get("Targets", [])]
            if ids:
                ev.remove_targets(Rule=cli_rule, EventBusName=pipeline["bus"], Ids=ids)
            ev.delete_rule(Name=cli_rule, EventBusName=pipeline["bus"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop_cli_rule)
    # subprocess_env() passes the check's own credentials and strips AWS_PROFILE.
    created = subprocess.run(
        [aws, "events", "put-rule", "--region", ctx.region, "--name", cli_rule,
         "--event-bus-name", pipeline["bus"], "--state", "ENABLED",
         "--event-pattern", json.dumps({"source": [cli_source]}),
         "--query", "RuleArn", "--output", "text"],
        env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
    assert created.returncode == 0, f"aws events put-rule failed: {created.stderr[-400:]}"
    cli_arn = created.stdout.strip()
    assert cli_arn.endswith(f":rule/{pipeline['bus']}/{cli_rule}"), (
        f"the CLI returned rule arn {cli_arn!r}; real AWS qualifies a custom-bus rule arn with the "
        f"bus"
    )
    assert ev.describe_rule(Name=cli_rule, EventBusName=pipeline["bus"])["Arn"] == cli_arn, (
        "the SDK's describe_rule and the CLI disagree about the rule arn"
    )

    lam.add_permission(
        FunctionName=pipeline["function"], StatementId="eventbridge-cli-rule",
        Action="lambda:InvokeFunction", Principal="events.amazonaws.com", SourceArn=cli_arn)
    ev.put_targets(Rule=cli_rule, EventBusName=pipeline["bus"],
                   Targets=[{"Id": "lambda-exporter", "Arn": pipeline["function_arn"]}])

    published = _health_detail()
    _publish(ev, pipeline["bus"], source=cli_source, detail=published)
    landed = _poll_keys(s3, pipeline["bucket"], lambda keys: len(keys) >= 1,
                        description="the CLI-created rule delivering")
    exported = json.loads(
        s3.get_object(Bucket=pipeline["bucket"], Key=landed[0])["Body"].read().decode("utf-8"))
    assert exported == published, (
        f"the CLI-created rule delivered {exported!r}, published {published!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

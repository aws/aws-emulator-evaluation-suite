"""health-ev-list-targets-by-rule-reports-only-the-id-and-arn-it-was-given."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "health-ev-list-targets-by-rule-reports-only-the-id-and-arn-it-was-given"
GROUP = "health-export-target-round-trip"
SERVICES = ["events", "lambda"]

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


def _zipped(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("lambda_function.py", source)
    return buf.getvalue()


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


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A target attached with only `Id` and `Arn` lists back with only those keys (Input, InputPath,
    RoleArn, RetryPolicy etc. absent, not defaulted), and a rule with no targets lists `[]`.
    """
    ev = ctx.client("events")

    pipeline = _pipeline(ctx, pattern={"source": [_PROXY_SOURCE]})
    targets = ev.list_targets_by_rule(Rule=pipeline["rule"], EventBusName=pipeline["bus"])[
        "Targets"]
    assert len(targets) == 1, f"the rule reports {len(targets)} targets: {targets!r}"
    target = targets[0]
    assert sorted(target) == ["Arn", "Id"], (
        f"the target reports {sorted(target)!r}; real AWS reports exactly the Id and the Arn it was "
        f"given and defaults nothing"
    )
    assert target["Id"] == "lambda-exporter", f"the target Id is {target['Id']!r}"
    assert target["Arn"] == pipeline["function_arn"], (
        f"the target Arn is {target['Arn']!r}, the function arn is {pipeline['function_arn']!r}"
    )
    for absent in ("Input", "InputPath", "InputTransformer", "RoleArn", "RetryPolicy",
                   "DeadLetterConfig", "HttpParameters"):
        assert absent not in target, (
            f"the unset {absent!r} came back as {target.get(absent)!r}; real AWS omits it"
        )

    # A rule with no targets reports an EMPTY LIST, not an absent key.
    empty_rule = ctx.unique_name("sim2real-scn-hev-notgt-")

    def _drop_empty() -> None:
        try:
            ev.delete_rule(Name=empty_rule, EventBusName=pipeline["bus"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop_empty)
    ev.put_rule(Name=empty_rule, EventBusName=pipeline["bus"], State="ENABLED",
                EventPattern=json.dumps({"source": [_PROXY_SOURCE]}),
                Tags=[{"Key": "sim2real", "Value": CHECK}])
    listed = ev.list_targets_by_rule(Rule=empty_rule, EventBusName=pipeline["bus"])
    assert listed["Targets"] == [], (
        f"a rule with no targets reports {listed['Targets']!r}"
    )
    assert "NextToken" not in listed, (
        f"a single-page target list carries a NextToken: {listed.get('NextToken')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

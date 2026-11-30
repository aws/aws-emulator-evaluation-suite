"""health-ev-the-export-bucket-wipe-is-idempotent-and-converges-to-empty."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "health-ev-the-export-bucket-wipe-is-idempotent-and-converges-to-empty"
GROUP = "environment-fidelity"
SERVICES = ["events", "lambda", "s3"]

#: Delivery to S3 lands seconds after PutEvents; 180 s is the tail allowance, kept below the
#: 300 s check budget.
_DELIVERY_DEADLINE_S = 180.0

#: A source EventBridge will actually accept from a caller. `aws.health` cannot be used: PutEvents
#: refuses any entry whose Source begins with the reserved lowercase `aws.` prefix, per entry, with
#: HTTP 200 and NotAuthorizedForSourceException.
_PROXY_SOURCE = "sim2real.health.proxy"

#: The handler exports `event["detail"]` and only `event["detail"]`, and it refuses a detail with
#: no `eventArn`, so the RULE's filtering stays separable from the HANDLER's validation.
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
    """Every current key in the export bucket, paginated — the far end of the chain."""
    out: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        out.extend(obj["Key"] for obj in page.get("Contents") or [])
    return sorted(out)


def _versions(s3, bucket: str) -> list[str]:
    """Every object-version id and delete-marker id in the bucket, paginated."""
    out: list[str] = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        out.extend(v["VersionId"]
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []))
    return sorted(out)


def _wipe(s3, bucket: str) -> int:
    """Delete every object version and delete marker, then every current object. Returns what
    remains, read back through an independent listing.
    """
    versions = s3.get_paginator("list_object_versions")
    for page in versions.paginate(Bucket=bucket):
        batch = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                 for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": obj["Key"]} for obj in page.get("Contents") or []]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
    return len(_keys(s3, bucket))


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
    """Provision the pipeline: a versioned export bucket, execution role, exporter Lambda, custom
    bus, rule, invoke permission and target; every teardown is registered before the resource it
    undoes, including a reap loop for the Lambda log group, which outlives `delete_function` and can
    be recreated by a stream that flushes after the delete.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    ev = ctx.client("events")
    logs = ctx.client("logs")
    ctx.verify_account_safety()

    bucket = ctx.unique_name("sim2real-scn-hev-bkt-")

    def _drop_bucket() -> None:
        try:
            _wipe(s3, bucket)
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
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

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
        """A reap loop, not a single delete: the group is created lazily, `delete_function` does
        not remove it, and a stream still flushing after the delete can recreate it, so absence has
        to hold across three consecutive polls before this returns.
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
        raise AssertionError(f"logs {log_group} kept reappearing after 14 reap rounds")

    def _drop_function() -> None:
        try:
            lam.delete_function(FunctionName=function_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_reap_log_group)  # registered before the function -> pops after its delete
    ctx.on_cleanup(_drop_function)

    # A fresh role is not immediately assumable by Lambda: create_function fails
    # InvalidParameterValueException until it is. CloudFormation hides this wait; a carve inherits
    # none of it, so the bounded retry has to be here.
    deadline = time.monotonic() + 120.0
    last_error = None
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
            last_error = exc.response["Error"]["Code"]
            if last_error != "InvalidParameterValueException" or time.monotonic() > deadline:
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


@tags("axis:happy-path", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """Wiping the export bucket's objects, old versions and delete markers converges to empty, is
    idempotent on a repeat pass, and the pipeline still delivers afterward — a reset that restores
    the baseline on a versioned bucket rather than breaking the estate.
    """
    ev = ctx.client("events")
    s3 = ctx.client("s3")

    pipeline = _pipeline(ctx, pattern={"source": [_PROXY_SOURCE]})
    bucket = pipeline["bucket"]
    assert _keys(s3, bucket) == [], f"the fresh export bucket is not empty: {_keys(s3, bucket)!r}"
    assert _versions(s3, bucket) == [], (
        f"the freshly versioned export bucket already holds version-list entries: "
        f"{_versions(s3, bucket)!r}"
    )

    published = _health_detail()
    for _ in range(3):
        _publish(ev, pipeline["bus"], detail=published)
    seeded = _poll_keys(s3, bucket, lambda keys: len(keys) >= 3,
                        description="three published events reaching S3")
    assert len(seeded) == 3, f"three events produced {len(seeded)} objects: {seeded!r}"

    # One delivered key gets a second version and then a delete marker — the version-aware edge a
    # reset on an unversioned bucket never has to clear.
    touched = seeded[0]
    s3.put_object(Bucket=bucket, Key=touched, Body=b"{}", ContentType="application/json")
    s3.delete_object(Bucket=bucket, Key=touched)
    assert touched not in _keys(s3, bucket), (
        f"{touched!r} is still current after its own delete; a delete marker should hide it"
    )
    before = _versions(s3, bucket)
    assert len(before) >= 5, (
        f"expected at least 5 version-list entries (3 keys' first versions, {touched!r}'s second "
        f"version and its delete marker), got {len(before)}: {before!r}"
    )

    first = _wipe(s3, bucket)
    second = _wipe(s3, bucket)
    assert first == second == 0, (
        f"the reset is not idempotent or did not converge: the first pass left {first} objects, the "
        f"second left {second}, expected 0 both times"
    )
    assert _keys(s3, bucket) == [], (
        f"the bucket still holds {_keys(s3, bucket)!r} after two wipes"
    )
    assert _versions(s3, bucket) == [], (
        f"the bucket still holds {_versions(s3, bucket)!r} version-list entries after two wipes; "
        f"the wipe must remove every version and delete marker, not just the current listing"
    )

    # The estate survived the reset: the pipeline still delivers into the emptied, still-versioned
    # bucket.
    _publish(ev, pipeline["bus"], detail=published)
    landed = _poll_keys(s3, bucket, lambda keys: len(keys) >= 1,
                        description="the pipeline delivering after the reset")
    assert len(landed) == 1, f"delivery after the reset produced {landed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""s3-notification-to-alias-fails-under-the-alias-invoke-config."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-notification-to-alias-fails-under-the-alias-invoke-config"
GROUP = "async-failure-destination"
SERVICES = ["lambda", "s3"]

ALIAS = "live"
ARRIVAL_CAP_S = 300.0
READY_CAP_S = 90.0

# Version 1: refuses every S3 record; a probe event proves the execution role can reach the bucket.
_PINNED_CODE = '''
import os
import uuid

import boto3

s3 = boto3.client("s3")


def handler(event, context):
    if event.get("probe"):
        bucket = os.environ["RECORD_BUCKET"]
        s3.list_objects_v2(Bucket=bucket, MaxKeys=1)
        s3.put_object(Bucket=bucket, Key="probe/" + uuid.uuid4().hex, Body=b"")
        return {"probe": "ok"}
    keys = [r["s3"]["object"]["key"] for r in event["Records"]]
    raise RuntimeError("version one refuses " + ",".join(keys))
'''

# $LATEST after the publish: accepts every record, so only the pinned version can fail.
_LATEST_CODE = '''
def handler(event, context):
    return {"accepted": len(event.get("Records", []))}
'''


def _archive(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", source)
    return buf.getvalue()


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, kept under the runner's remaining time so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 20.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_bucket(ctx, s3, name: str) -> None:
    args = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)


def _drain_bucket(s3, name: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if batch:
            s3.delete_objects(Bucket=name, Delete={"Objects": batch, "Quiet": True})
    s3.delete_bucket(Bucket=name)


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _drop_function(ctx, lam, fn: str) -> None:
    """Delete the function and wait until it reads as gone, so its role outlives it."""
    lam.delete_function(FunctionName=fn)
    deadline = time.monotonic() + _budget_s(ctx, 40.0)
    while True:
        try:
            lam.get_function(FunctionName=fn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function {fn} still readable 40s after its delete")
        time.sleep(1.0)


def _until_role_usable(call, what: str):
    """Retry ``call`` while a new execution role is not yet assumable: 10 attempts, backing off."""
    pause = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{what} never accepted the execution role")


def _record_keys(s3, bucket: str, prefix: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return [o["Key"] for page in pages for o in page.get("Contents", [])]


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An S3 event sent to a function alias fails in the alias's version under the alias's own async
    settings: one attempt, a record naming the alias and version 1, not the unqualified settings.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-configuring.html
    """
    s3 = ctx.client("s3")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    records = ctx.unique_name("sim2real-xsvc-rec-").lower()[:63]
    source = ctx.unique_name("sim2real-xsvc-in-").lower()[:63]
    fn = ctx.unique_name("sim2real-xsvc-alias-")[:64]
    role = ctx.unique_name("sim2real-xsvc-exec-")[:64]
    bucket_tags = {"TagSet": [{"Key": "sim2real", "Value": "xsvc"}]}

    _new_bucket(ctx, s3, records)
    ctx.on_cleanup(_teardown(lambda: _drain_bucket(s3, records), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=records, Tagging=bucket_tags)

    assume = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(assume),
        Tags=[{"Key": "sim2real", "Value": "xsvc"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    # The two actions an S3 on-failure destination needs, on the record bucket only.
    write_records = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{records}", f"arn:aws:s3:::{records}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="record-bucket",
                        PolicyDocument=json.dumps(write_records))

    fn_arn = _until_role_usable(
        lambda: lam.create_function(
            FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="main.handler",
            Code={"ZipFile": _archive(_PINNED_CODE)}, Timeout=15, MemorySize=128,
            Environment={"Variables": {"RECORD_BUCKET": records}},
            Tags={"sim2real": "xsvc"},
        )["FunctionArn"],
        "CreateFunction",
    )
    ctx.on_cleanup(_teardown(lambda: _drop_function(ctx, lam, fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 45})

    version = lam.publish_version(FunctionName=fn)["Version"]
    ctx.on_cleanup(_teardown(lambda v=version: lam.delete_function(FunctionName=fn, Qualifier=v),
                             "ResourceNotFoundException"))
    assert version == "1", f"the first published version was {version!r}, expected '1'"
    alias_arn = lam.create_alias(FunctionName=fn, Name=ALIAS, FunctionVersion=version)["AliasArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_alias(FunctionName=fn, Name=ALIAS),
                             "ResourceNotFoundException"))
    assert alias_arn == f"{fn_arn}:{ALIAS}", (
        f"alias ARN ends {alias_arn.split(':')[-2:]!r}, expected the function ARN plus {ALIAS!r}"
    )

    lam.update_function_code(FunctionName=fn, ZipFile=_archive(_LATEST_CODE))
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 45})

    # The role's grant on the record bucket must be live before any S3 event, or the record
    # itself could not be written.
    deadline = time.monotonic() + _budget_s(ctx, READY_CAP_S)
    while True:
        probe = lam.invoke(FunctionName=fn, Qualifier=version, Payload=b'{"probe": true}')
        if "FunctionError" not in probe:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"probe of version 1 kept failing: {probe['Payload'].read()!r}")
        time.sleep(2.0)

    # Unqualified settings that would retry twice and keep no record: they must not apply.
    lam.put_function_event_invoke_config(FunctionName=fn, MaximumRetryAttempts=2)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_event_invoke_config(FunctionName=fn),
                             "ResourceNotFoundException"))
    destination = f"arn:aws:s3:::{records}"
    _until_role_usable(
        lambda: lam.put_function_event_invoke_config(
            FunctionName=fn, Qualifier=ALIAS, MaximumRetryAttempts=0,
            DestinationConfig={"OnFailure": {"Destination": destination}},
        ),
        "PutFunctionEventInvokeConfig",
    )
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_function_event_invoke_config(FunctionName=fn, Qualifier=ALIAS),
        "ResourceNotFoundException"))
    on_alias = lam.get_function_event_invoke_config(FunctionName=fn, Qualifier=ALIAS)
    assert (on_alias["FunctionArn"], on_alias["MaximumRetryAttempts"]) == (alias_arn, 0), (
        f"alias invoke config read back retries {on_alias['MaximumRetryAttempts']!r}"
    )

    _new_bucket(ctx, s3, source)
    ctx.on_cleanup(_teardown(lambda: _drain_bucket(s3, source), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=source, Tagging=bucket_tags)

    lam.add_permission(
        FunctionName=fn, Qualifier=ALIAS, StatementId="bucket-events",
        Action="lambda:InvokeFunction", Principal="s3.amazonaws.com",
        SourceArn=f"arn:aws:s3:::{source}", SourceAccount=ctx.account,
    )
    ctx.on_cleanup(_teardown(
        lambda: lam.remove_permission(FunctionName=fn, Qualifier=ALIAS, StatementId="bucket-events"),
        "ResourceNotFoundException"))

    s3.put_bucket_notification_configuration(
        Bucket=source,
        NotificationConfiguration={"LambdaFunctionConfigurations": [{
            "Id": "puts-to-alias",
            "LambdaFunctionArn": alias_arn,
            "Events": ["s3:ObjectCreated:Put"],
            "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": "incoming/"}]}},
        }]},
    )
    ctx.on_cleanup(_teardown(
        lambda: s3.put_bucket_notification_configuration(Bucket=source, NotificationConfiguration={}),
        "NoSuchBucket"))
    wired = s3.get_bucket_notification_configuration(Bucket=source)["LambdaFunctionConfigurations"]
    assert [c["LambdaFunctionArn"] for c in wired] == [alias_arn], (
        f"the notification targets {len(wired)} function ARN(s), expected the alias ARN alone"
    )

    key = f"incoming/{uuid.uuid4().hex[:12]}.csv"
    body = b"id,amount\n7,19.99\n"
    s3.put_object(Bucket=source, Key=key, Body=body)

    prefix = f"aws/lambda/async/{fn}/"
    deadline = time.monotonic() + _budget_s(ctx, ARRIVAL_CAP_S)
    while True:
        found = _record_keys(s3, records, prefix)
        if found:
            break
        if time.monotonic() > deadline:
            elsewhere = [k for k in _record_keys(s3, records, "") if not k.startswith("probe/")]
            raise AssertionError(
                f"no invocation record under {prefix!r} after {ARRIVAL_CAP_S:.0f}s; "
                f"other keys: {elsewhere!r}"
            )
        time.sleep(2.0)
    assert len(found) == 1, f"{len(found)} invocation records for one failed event: {found!r}"
    doc = json.loads(s3.get_object(Bucket=records, Key=found[0])["Body"].read())

    request = doc["requestContext"]
    assert request["functionArn"] == alias_arn, (
        f"record functionArn ends {request['functionArn'].split(':')[-2:]!r}, expected the alias ARN"
    )
    assert request["condition"] == "RetriesExhausted", f"condition was {request['condition']!r}"
    assert request["approximateInvokeCount"] == 1, (
        f"approximateInvokeCount {request['approximateInvokeCount']!r}: the alias allows no retry"
    )

    response = doc["responseContext"]
    assert response["executedVersion"] == version, (
        f"executedVersion {response['executedVersion']!r}, expected the alias target {version!r}"
    )
    assert response["functionError"] == "Unhandled", f"functionError {response['functionError']!r}"
    failure = doc["responsePayload"]
    assert (failure["errorType"], failure["errorMessage"]) == (
        "RuntimeError", f"version one refuses {key}"
    ), f"responsePayload error was {(failure.get('errorType'), failure.get('errorMessage'))!r}"

    event = doc["requestPayload"]["Records"]
    assert len(event) == 1, f"the record carries {len(event)} S3 records, expected 1"
    obj = event[0]["s3"]
    assert (event[0]["eventName"], obj["bucket"]["name"], obj["object"]["key"]) == (
        "ObjectCreated:Put", source, key
    ), f"recorded event was {(event[0]['eventName'], obj['object']['key'])!r} on another bucket"
    assert obj["object"]["size"] == len(body), f"recorded size {obj['object']['size']!r}"
    assert obj["configurationId"] == "puts-to-alias", (
        f"recorded configurationId {obj['configurationId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

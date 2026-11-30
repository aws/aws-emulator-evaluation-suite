"""same-key-overwrite-invokes-the-notification-target-a-second-time."""

from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from behavioral_harness import tags

CHECK = "same-key-overwrite-invokes-the-notification-target-a-second-time"
GROUP = "environment-fidelity"
SERVICES = ["dynamodb", "lambda", "rekognition", "s3"]

#: S3 notification arming plus two deliveries. Measured on real AWS the configuration armed on round 1
#: in 15 s, but AWS documents "usually about five minutes" and bounds it nowhere, so the deadline is
#: generous. Declared above 300 s so `behavioral_validate._suite_has_slow_checks` lifts the whole
#: suite's wrapper — there is no slow-check flag and there must never be one again.
_NOTIFICATION_ARMING_DEADLINE_S = 600
_ROLE_ASSUMABLE_DEADLINE_S = 600

#: A marker handler: one UNCONDITIONAL row per invocation, keyed on the S3 key plus the request id, so
#: invocations are counted from the data plane rather than from Lambda's Invocations metric (which is
#: aggregated on a delay and cannot attribute a count to a specific put).
_MARKER = """import os

import boto3

_ddb = boto3.client("dynamodb")


def handler(event, context):
    key = event["Records"][0]["s3"]["object"]["key"]
    _ddb.put_item(
        TableName=os.environ["TABLE_NAME"],
        Item={
            "image_name": {"S": key + "#" + context.aws_request_id},
            "object_key": {"S": key},
            "request_id": {"S": context.aws_request_id},
        },
    )
    return {"ok": True}
"""

_FIRST_B64 = (
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgMCAgMDAwMEAwMEBQgFBQQEBQoHBwYIDAoMDAsKCwsNDhIQDQ4R"
    "DgsLEBYQERMUFRUVDA8XGBYUGBIUFRT/2wBDAQMEBAUEBQkFBQkUDQsNFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU"
    "FBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBT/wAARCABAAEADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAA"
    "AAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAk"
    "M2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKT"
    "lJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QA"
    "HwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdh"
    "cRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hp"
    "anN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk"
    "5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDwKiiivzI/uMKKKKACiiigAooooAKKKKACiiigAooooAKKKKAC"
    "iiigAooooAKKKKACiiigAooooAKKKKACiiigAooooA//2Q=="
)
_SECOND_B64 = (
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgMCAgMDAwMEAwMEBQgFBQQEBQoHBwYIDAoMDAsKCwsNDhIQDQ4R"
    "DgsLEBYQERMUFRUVDA8XGBYUGBIUFRT/2wBDAQMEBAUEBQkFBQkUDQsNFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU"
    "FBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBT/wAARCABAAEADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAA"
    "AAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAk"
    "M2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKT"
    "lJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QA"
    "HwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdh"
    "cRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hp"
    "anN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk"
    "5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwD5cooor+yD86CiiigAooooAKKKKACiiigAooooAKKKKACiiigA"
    "ooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKAP/2Q=="
)


@tags("axis:happy-path", "cap:c3", "concern:e2e", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """Two PutObject calls for the SAME key in an unversioned bucket produce two DISTINCT Lambda
    invocations: S3 raises a second ObjectCreated event for the overwrite, and the notification
    delivers it again, counted from marker rows a target cannot swallow on its own write path.
    """
    s3 = ctx.client("s3")
    ddb = ctx.client("dynamodb")
    lam = ctx.client("lambda")
    account = ctx.client("sts").get_caller_identity()["Account"]

    bucket = _bucket(ctx, s3)
    table = _table(ctx, ddb)
    fn, arn = _function(ctx, lam, table)
    lam.add_permission(FunctionName=fn, StatementId="sim2real-s3-invoke",
                       Action="lambda:InvokeFunction", Principal="s3.amazonaws.com",
                       SourceArn=f"arn:aws:s3:::{bucket}", SourceAccount=account)
    ctx.on_cleanup(lambda: _remove(ctx, fn, "sim2real-s3-invoke"))
    _put_notification(s3, bucket, arn)

    # The bucket must be unversioned for "the same key was overwritten" to be the thing under test.
    assert "Status" not in s3.get_bucket_versioning(Bucket=bucket), (
        f"the bucket must never have been versioned; GetBucketVersioning returned "
        f"{s3.get_bucket_versioning(Bucket=bucket)!r}"
    )

    first, second = base64.b64decode(_FIRST_B64), base64.b64decode(_SECOND_B64)
    assert first != second, "the re-upload must carry different bytes from the first upload"

    # Arming is not observable through any API, so probe with a NEW key each round: an event that fires
    # before the configuration arms is dropped and never redelivered, so one probe can be lost.
    armed_key = _wait_for_arming(ctx, s3, ddb, bucket, table, first)
    assert armed_key.startswith("probe-") and armed_key.endswith(".jpg"), (
        f"the probe that armed the configuration must be one of the .jpg keys this check uploaded — "
        f"a delivery for anything else would mean the suffix filter matched something it should not; "
        f"got {armed_key!r}"
    )

    # Now the claim, on a key of its own.
    key = "alpha.jpg"
    s3.put_object(Bucket=bucket, Key=key, Body=first, ContentType="image/jpeg")
    one = _poll(lambda: _markers(ddb, table, key), lambda m: len(m) >= 1,
                timeout_s=float(_NOTIFICATION_ARMING_DEADLINE_S),
                description=f"the first put of {key} produced an invocation marker")
    assert len(one) >= 1, f"the first upload must invoke the handler; markers were {one!r}"

    s3.put_object(Bucket=bucket, Key=key, Body=second, ContentType="image/jpeg")
    both = _poll(lambda: _markers(ddb, table, key), lambda m: len(m) >= 2,
                 timeout_s=float(_NOTIFICATION_ARMING_DEADLINE_S),
                 description=f"the overwrite of {key} produced a SECOND invocation marker")
    assert len(both) >= 2, (
        f"an overwrite under the same key must raise a second ObjectCreated event and invoke the "
        f"handler again; only {len(both)} invocation(s) were recorded: {both!r}"
    )
    assert len(set(both)) == len(both), (
        f"each invocation carries its own request id, so the markers must be distinct; got {both!r}"
    )
    assert all(m.startswith(f"{key}#") for m in _marker_ids(ddb, table, key)), (
        f"every marker must name the overwritten key; got {_marker_ids(ddb, table, key)!r}"
    )

    # And the object namespace did NOT grow: one key, two events.
    keys = _keys(s3, bucket)
    assert keys.count(key) == 1, (
        f"two puts of one key leave exactly one object; the bucket lists {keys!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == second, (
        f"the surviving object holds the SECOND upload's bytes, so the second event was raised for "
        f"content that really did change; GetObject returned {len(body)} bytes"
    )


# ===== helpers =====
def _poll(probe, predicate, *, timeout_s=180.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _within_round(probe, deadline: float):
    """Poll *probe* every 2 s for one 15 s delivery round (capped by *deadline*); first truthy value."""
    end = min(time.monotonic() + 15, deadline)
    while True:
        got = probe()
        if got or time.monotonic() >= end:
            return got
        time.sleep(2)


def _wait_for_arming(ctx, s3, ddb, bucket: str, table: str, body: bytes) -> str:
    """Upload a NEW probe key each round until one is delivered; returns the key that landed."""
    deadline = time.monotonic() + _NOTIFICATION_ARMING_DEADLINE_S
    rnd = 0
    while time.monotonic() < deadline:
        rnd += 1
        key = f"probe-{rnd}.jpg"
        s3.put_object(Bucket=bucket, Key=key, Body=body, ContentType="image/jpeg")
        if _within_round(lambda: _markers(ddb, table, key), deadline):
            return key
    raise AssertionError(
        f"no probe upload was delivered to the handler within "
        f"{_NOTIFICATION_ARMING_DEADLINE_S}s over {rnd} rounds — the notification configuration "
        f"never armed"
    )


def _marker_ids(ddb, table: str, key: str) -> list[str]:
    """Every marker row for *key*, PAGINATED. Scan returns one page at a time, so a bare Count would
    under-report as soon as the table spans a page."""
    out: list[str] = []
    for page in ddb.get_paginator("scan").paginate(
            TableName=table,
            FilterExpression="object_key = :k",
            ExpressionAttributeValues={":k": {"S": key}}):
        out.extend(i["image_name"]["S"] for i in page.get("Items") or [])
    return sorted(out)


def _markers(ddb, table: str, key: str) -> list[str]:
    """The request ids that processed *key*."""
    return sorted(m.split("#", 1)[1] for m in _marker_ids(ddb, table, key))


def _keys(s3, bucket: str) -> list[str]:
    out: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        out.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(out)


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-scn-images-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":  # us-east-1 is the one region CreateBucket rejects a LocationConstraint for
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    return name


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _table(ctx, ddb) -> str:
    name = ctx.unique_name("sim2real-scn-markers-")
    ddb.create_table(TableName=name,
                     AttributeDefinitions=[{"AttributeName": "image_name", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "image_name", "KeyType": "HASH"}],
                     ProvisionedThroughput={"ReadCapacityUnits": 5, "WriteCapacityUnits": 5},
                     Tags=[{"Key": "sim2real", "Value": "reference-architectures"}])
    ctx.on_cleanup(lambda: ctx.client("dynamodb").delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    return name


def _zipped(src: str, name: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        z.writestr(info, src)
    return buf.getvalue()


def _function(ctx, lam, table: str) -> tuple[str, str]:
    from botocore.exceptions import ClientError

    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-scn-markrole-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "reference-architectures"}])
    ctx.on_cleanup(lambda: ctx.client("iam").delete_role(RoleName=role))
    iam.put_role_policy(RoleName=role, PolicyName="inline", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
            "dynamodb:PutItem"]}]}))
    ctx.on_cleanup(lambda: ctx.client("iam").delete_role_policy(RoleName=role,
                                                               PolicyName="inline"))
    arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    fn = ctx.unique_name("sim2real-scn-markfn-")
    deadline = time.monotonic() + _ROLE_ASSUMABLE_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        try:
            cfg = lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=arn, Handler="index.handler",
                Code={"ZipFile": _zipped(_MARKER, "index.py")}, Timeout=60,
                Environment={"Variables": {"TABLE_NAME": table}},
                Tags={"sim2real": "reference-architectures"})
            break
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
            if last != "InvalidParameterValueException":
                raise
            time.sleep(5)
    else:
        raise AssertionError(
            f"Lambda never accepted the freshly created role within "
            f"{_ROLE_ASSUMABLE_DEADLINE_S}s; last error code was {last!r}"
        )
    ctx.on_cleanup(lambda: _drop_function(ctx, fn))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return fn, cfg["FunctionArn"]


def _drop_function(ctx, fn: str) -> None:
    """The function AND the log group Lambda created on first invocation, which delete_function does
    not remove."""
    from botocore.exceptions import ClientError

    try:
        ctx.client("lambda").delete_function(FunctionName=fn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    try:
        ctx.client("logs").delete_log_group(logGroupName=f"/aws/lambda/{fn}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _remove(ctx, fn: str, sid: str) -> None:
    from botocore.exceptions import ClientError

    try:
        ctx.client("lambda").remove_permission(FunctionName=fn, StatementId=sid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _put_notification(s3, bucket: str, arn: str) -> None:
    """The three suffix-filtered configurations the check installs, with the bounded
    InvalidArgument retry a freshly added lambda permission needs."""
    from botocore.exceptions import ClientError

    configuration = {"LambdaFunctionConfigurations": [
        {"Id": f"sim2real-cfg-{sfx.lstrip('.')}", "LambdaFunctionArn": arn,
         "Events": ["s3:ObjectCreated:*"],
         "Filter": {"Key": {"FilterRules": [{"Name": "suffix", "Value": sfx}]}}}
        for sfx in (".jpg", ".jpeg", ".png")]}
    deadline = time.monotonic() + _ROLE_ASSUMABLE_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        try:
            s3.put_bucket_notification_configuration(Bucket=bucket,
                                                    NotificationConfiguration=configuration)
            return
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
            if last != "InvalidArgument":
                raise
            time.sleep(5)
    raise AssertionError(
        f"S3 never accepted the notification configuration for {bucket!r}; last error code was "
        f"{last!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""suffix-filter-is-case-sensitive-so-an-uppercase-key-is-not-delivered."""

from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from behavioral_harness import tags

CHECK = "suffix-filter-is-case-sensitive-so-an-uppercase-key-is-not-delivered"
GROUP = "environment-fidelity"
SERVICES = ["dynamodb", "lambda", "rekognition", "s3"]

#: Notification arming plus four deliveries. Measured on real AWS the configuration armed on round 1 in
#: 15 s, but AWS documents "usually about five minutes" and bounds it nowhere. Declared above 300 s so
#: `behavioral_validate._suite_has_slow_checks` lifts the whole suite's wrapper — no flag, ever.
_NOTIFICATION_ARMING_DEADLINE_S = 600
_ROLE_ASSUMABLE_DEADLINE_S = 600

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
        },
    )
    return {"ok": True}
"""

_JPEG_B64 = (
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


@tags("axis:negative-delivery", "cap:c3", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """S3 suffix filter rules are LITERAL and case-sensitive: `alpha.JPG` is never delivered while
    lowercase `.jpg` keys uploaded alongside it are, and adding a `.JPG` rule makes the same key
    deliver.
    """
    s3 = ctx.client("s3")
    ddb = ctx.client("dynamodb")
    lam = ctx.client("lambda")
    account = ctx.client("sts").get_caller_identity()["Account"]
    image = base64.b64decode(_JPEG_B64)

    bucket = _bucket(ctx, s3)
    table = _table(ctx, ddb)
    fn, arn = _function(ctx, lam, table)
    lam.add_permission(FunctionName=fn, StatementId="sim2real-s3-invoke",
                       Action="lambda:InvokeFunction", Principal="s3.amazonaws.com",
                       SourceArn=f"arn:aws:s3:::{bucket}", SourceAccount=account)
    ctx.on_cleanup(lambda: _remove(ctx, fn, "sim2real-s3-invoke"))
    _put_notification(s3, bucket, arn, (".jpg", ".jpeg", ".png"))

    installed = s3.get_bucket_notification_configuration(Bucket=bucket)
    suffixes = sorted(c["Filter"]["Key"]["FilterRules"][0]["Value"]
                      for c in installed["LambdaFunctionConfigurations"])
    assert suffixes == [".jpeg", ".jpg", ".png"], (
        f"the three lowercase rules must be installed before the absence claim means anything; got "
        f"{suffixes!r}"
    )

    # Step 1-2: provision the broken path (an uppercase key) and the control path, then fan a single
    # pair of uploads so no propagation delta exists between them.
    _wait_for_arming(ctx, s3, ddb, bucket, table, image)
    s3.put_object(Bucket=bucket, Key="alpha.JPG", Body=image, ContentType="image/jpeg")
    s3.put_object(Bucket=bucket, Key="control-1.jpg", Body=image, ContentType="image/jpeg")

    # Step 3: the control's arrival is the barrier — the uppercase key's event, had the filter matched,
    # would have taken the same trip.
    _poll(lambda: _delivered(ddb, table, "control-1.jpg"), lambda n: n >= 1,
          timeout_s=float(_NOTIFICATION_ARMING_DEADLINE_S),
          description="the lowercase control key was delivered")

    # Step 4: require N FURTHER control deliveries. One arrival can be luck; a sustained control side
    # while the uppercase side stays at zero cannot.
    for n in (2, 3):
        s3.put_object(Bucket=bucket, Key=f"control-{n}.jpg", Body=image, ContentType="image/jpeg")
        _poll(lambda n=n: _delivered(ddb, table, f"control-{n}.jpg"), lambda c: c >= 1,
              timeout_s=float(_NOTIFICATION_ARMING_DEADLINE_S),
              description=f"lowercase control key control-{n}.jpg was delivered")
    assert _delivered(ddb, table, "alpha.JPG") == 0, (
        f"suffix rules are literal and case-sensitive, so `.jpg` must not match `alpha.JPG` — three "
        f"lowercase keys were delivered in the same window and the uppercase one recorded "
        f"{_delivered(ddb, table, 'alpha.JPG')} invocation(s)"
    )
    # The object itself is there, so the absence is delivery and not storage.
    assert s3.head_object(Bucket=bucket, Key="alpha.JPG")["ContentLength"] == len(image), (
        f"the uppercase object must be stored — the absence is about DELIVERY, not about the put; "
        f"HeadObject reports {s3.head_object(Bucket=bucket, Key='alpha.JPG')!r}"
    )

    # Step 5: repair the ONE broken thing — add a `.JPG` rule — and re-upload the same key. Without
    # this a typo in the key would also "pass".
    #
    # PutBucketNotificationConfiguration is a full REPLACE, so the repaired configuration has to arm
    # all over again, and an event that fires before it arms is DROPPED and never redelivered.
    # Measured: a single re-upload here never landed inside 600 s while an armed configuration
    # delivered the same key in 10 s. So the re-upload is a LOOP, one put per round.
    landed = _redeliver(s3, ddb, bucket, table, image,
                        lambda: _put_notification(s3, bucket, arn,
                                                  (".jpg", ".jpeg", ".png", ".JPG")))
    assert landed >= 1, (
        f"with a `.JPG` rule installed the same key must be delivered, which proves the handler and "
        f"the bucket were reachable all along and only the filter's case suppressed it; got {landed}"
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


def _wait_for_arming(ctx, s3, ddb, bucket: str, table: str, body: bytes) -> None:
    """A NEW probe key each round: an event that fires before the configuration arms is dropped and
    never redelivered, so a single probe can be lost with no recovery."""
    deadline = time.monotonic() + _NOTIFICATION_ARMING_DEADLINE_S
    rnd = 0
    while time.monotonic() < deadline:
        rnd += 1
        key = f"probe-{rnd}.jpg"
        s3.put_object(Bucket=bucket, Key=key, Body=body, ContentType="image/jpeg")
        if _within_round(lambda: _delivered(ddb, table, key), deadline):
            return
    raise AssertionError(
        f"no probe upload reached the handler within {_NOTIFICATION_ARMING_DEADLINE_S}s over {rnd} "
        f"rounds — the notification configuration never armed, so no absence below would be evidence"
    )


def _redeliver(s3, ddb, bucket: str, table: str, image: bytes, repair) -> int:
    """Repair the filter, then re-upload the uppercase key once per round until it is delivered.

    One put is not enough: a replaced notification configuration re-arms, and an event that fires
    before it arms is dropped with no redelivery. Uploading the SAME key each round is deliberate —
    the claim is about THAT key, and every put is a fresh ObjectCreated event.
    """
    repair()
    deadline = time.monotonic() + _NOTIFICATION_ARMING_DEADLINE_S
    rounds = 0
    while time.monotonic() < deadline:
        rounds += 1
        s3.put_object(Bucket=bucket, Key="alpha.JPG", Body=image, ContentType="image/jpeg")
        got = _within_round(lambda: _delivered(ddb, table, "alpha.JPG"), deadline)
        if got:
            return got
    raise AssertionError(
        f"the uppercase key was still not delivered after {rounds} re-uploads within "
        f"{_NOTIFICATION_ARMING_DEADLINE_S}s of installing a `.JPG` rule — without this step the "
        f"absence above would not be attributable to the filter"
    )


def _delivered(ddb, table: str, key: str) -> int:
    """How many invocations processed *key*, PAGINATED over the marker table."""
    total = 0
    for page in ddb.get_paginator("scan").paginate(
            TableName=table, FilterExpression="object_key = :k",
            ExpressionAttributeValues={":k": {"S": key}}):
        total += len(page.get("Items") or [])
    return total


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-scn-images-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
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
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
        return
    try:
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
    from botocore.exceptions import ClientError

    try:
        ctx.client("lambda").delete_function(FunctionName=fn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    logs = ctx.client("logs")
    group = f"/aws/lambda/{fn}"
    for _ in range(6):
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(5)
    raise AssertionError(f"{group} kept reappearing after delete_log_group")


def _remove(ctx, fn: str, sid: str) -> None:
    from botocore.exceptions import ClientError

    try:
        ctx.client("lambda").remove_permission(FunctionName=fn, StatementId=sid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _put_notification(s3, bucket: str, arn: str, suffixes: tuple[str, ...]) -> None:
    """PutBucketNotificationConfiguration is a FULL REPLACE, with the bounded InvalidArgument retry a
    freshly added lambda permission needs."""
    from botocore.exceptions import ClientError

    configuration = {"LambdaFunctionConfigurations": [
        {"Id": f"sim2real-cfg-{i}", "LambdaFunctionArn": arn, "Events": ["s3:ObjectCreated:*"],
         "Filter": {"Key": {"FilterRules": [{"Name": "suffix", "Value": sfx}]}}}
        for i, sfx in enumerate(suffixes)]}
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

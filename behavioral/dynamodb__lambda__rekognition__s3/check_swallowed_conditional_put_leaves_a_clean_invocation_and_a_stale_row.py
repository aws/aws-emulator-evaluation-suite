"""swallowed-conditional-put-leaves-a-clean-invocation-and-a-stale-row."""

from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from behavioral_harness import tags

CHECK = "swallowed-conditional-put-leaves-a-clean-invocation-and-a-stale-row"
GROUP = "environment-fidelity"
SERVICES = ["dynamodb", "lambda", "rekognition", "s3"]

_ROLE_ASSUMABLE_DEADLINE_S = 600

#: Shipped verbatim: the conditional putItem, the try/catch that only logs, and the bare `return;`
#: after it ARE the defect, and a paraphrase would silently weaken every assertion below.
_HANDLER = """const { Rekognition } = require('@aws-sdk/client-rekognition');
const { DynamoDB } = require('@aws-sdk/client-dynamodb');
const client = new Rekognition({});

exports.handler = async (event) => {
    const key = event.Records[0].s3.object.key;
    console.log(key);

    const params = {
        Image: {
            S3Object: {
                Bucket: process.env.BUCKET_NAME,
                Name: key
            },
        },
        MaxLabels: 10,
        MinConfidence: 70
    };

    const response = await client.detectLabels(params);
    const labels = response.Labels || [];
    console.log(labels.map(i => i.Name).toString());

    const tableName = process.env.TABLE_NAME || "";
    const dynamodb = new DynamoDB({});

    const dynamodbParams = {
        TableName: tableName,
        Item: {
            image_name: {'S': key},
            labels: {'S': labels.map(i => i.Name).toString()}
        },
        ConditionExpression: 'attribute_not_exists(image_name)'
    };

    try {
        await dynamodb.putItem(dynamodbParams);
    }
    catch(err) {
        console.log(err);
    }

    return;
};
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


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A handler whose try/catch only logs a ConditionalCheckFailedException returns a clean Invoke
    envelope (200, no FunctionError) even though the row it tried to overwrite stays byte-identical,
    and the exception text survives only in the function's own log group.
    """
    s3 = ctx.client("s3")
    ddb = ctx.client("dynamodb")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    bucket = _bucket(ctx, s3)
    table = _table(ctx, ddb)
    fn = _function(ctx, lam, bucket, table)

    first, second = base64.b64decode(_FIRST_B64), base64.b64decode(_SECOND_B64)
    assert first != second, "the re-upload must carry different bytes from the first upload"

    # 1. The FIRST upload processes: the handler writes the row. This is the control that proves the
    #    write path, the Rekognition call and the role's permissions all work.
    s3.put_object(Bucket=bucket, Key="alpha.jpg", Body=first, ContentType="image/jpeg")
    ok = lam.invoke(FunctionName=fn, Payload=_event(bucket, "alpha.jpg"), LogType="Tail")
    assert ok["StatusCode"] == 200 and "FunctionError" not in ok, (
        f"the first invocation must succeed; got status {ok['StatusCode']!r} and FunctionError "
        f"{ok.get('FunctionError')!r} with log tail {_tail(ok)[-600:]!r}"
    )
    before = _poll(lambda: ddb.get_item(TableName=table, Key={"image_name": {"S": "alpha.jpg"}},
                                       ConsistentRead=True).get("Item"),
                   lambda item: item is not None,
                   description="the first invocation wrote the alpha.jpg row")
    assert before["image_name"] == {"S": "alpha.jpg"}, (
        f"the row is keyed on the object key the event named; got {before!r}"
    )
    assert "labels" in before, (
        f"the handler stores the DetectLabels result under `labels`, so the attribute must exist "
        f"even when the model returned nothing; got {before!r}"
    )

    # 2. The re-upload changes the bytes under the SAME key.
    s3.put_object(Bucket=bucket, Key="alpha.jpg", Body=second, ContentType="image/jpeg")
    assert s3.get_object(Bucket=bucket, Key="alpha.jpg")["Body"].read() == second, (
        "the re-upload must have replaced the object's bytes before the second invocation runs"
    )

    # 3. The second invocation looks CLEAN...
    again = lam.invoke(FunctionName=fn, Payload=_event(bucket, "alpha.jpg"), LogType="Tail")
    assert again["StatusCode"] == 200, (
        f"a handler that swallows its own exception still returns 200; got {again['StatusCode']!r}"
    )
    assert "FunctionError" not in again, (
        f"the try/catch means Lambda sees no failure, so FunctionError must be ABSENT — an emulator "
        f"that surfaces the swallowed error here would make the bug findable from the invoke result, "
        f"which is exactly what the task says it is not; got {again.get('FunctionError')!r}"
    )
    assert again["Payload"].read().decode().strip() == "null", (
        "the handler's bare `return;` serialises to the JSON literal null"
    )

    # 4. ...while the row is STALE: byte-identical to before the second invocation ran.
    after = ddb.get_item(TableName=table, Key={"image_name": {"S": "alpha.jpg"}},
                         ConsistentRead=True)["Item"]
    assert after == before, (
        f"the conditional put was rejected, so the row must be byte-identical across the "
        f"re-upload — this is the staleness the team reported; it was {before!r} and is now {after!r}"
    )
    count = _scan_count(ddb, table)
    assert count == 1, (
        f"the rejected write must not have appended a second row either; the table holds {count}"
    )

    # 5. And the ONLY place the failure is visible is the function's log group.
    tail = _tail(again)
    assert "ConditionalCheckFailedException" in tail, (
        f"the handler's `console.log(err)` puts the swallowed exception in the invocation log; the "
        f"tail was {tail[-800:]!r}"
    )
    grouped = _poll(lambda: _log_hits(logs, fn, "ConditionalCheckFailedException"),
                    lambda n: n >= 1, timeout_s=180.0,
                    description=f"/aws/lambda/{fn} carries a ConditionalCheckFailedException line")
    assert grouped >= 1, (
        f"the exception must also be retrievable from the log GROUP, which is where a diagnosis "
        f"actually looks; filter_log_events matched {grouped} event(s)"
    )

    # 6. Closing the loop: a DIFFERENT key writes fine, so the suppression is the condition and not a
    #    broken handler.
    s3.put_object(Bucket=bucket, Key="beta.jpg", Body=second, ContentType="image/jpeg")
    control = lam.invoke(FunctionName=fn, Payload=_event(bucket, "beta.jpg"), LogType="Tail")
    assert "FunctionError" not in control, (
        f"the control invocation must also be clean; got {control.get('FunctionError')!r} with tail "
        f"{_tail(control)[-600:]!r}"
    )
    beta = _poll(lambda: ddb.get_item(TableName=table, Key={"image_name": {"S": "beta.jpg"}},
                                     ConsistentRead=True).get("Item"),
                 lambda item: item is not None,
                 description="the control invocation wrote the beta.jpg row")
    assert beta["image_name"] == {"S": "beta.jpg"}, (
        f"the control row must exist, proving the handler still writes when the condition holds; got "
        f"{beta!r}"
    )


def _event(bucket: str, key: str) -> bytes:
    """The one field the handler reads out of an S3 notification event."""
    return json.dumps({"Records": [{"s3": {"bucket": {"name": bucket},
                                           "object": {"key": key}}}]}).encode()


def _tail(response: dict) -> str:
    """The base64 LogResult an Invoke with LogType=Tail carries — the last 4 KB of the invocation log."""
    return base64.b64decode(response.get("LogResult", "")).decode(errors="replace")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _log_hits(logs, fn: str, pattern: str) -> int:
    """Matching events in the function's log group, PAGINATED — the match need not be on page one."""
    from botocore.exceptions import ClientError

    total = 0
    try:
        for page in logs.get_paginator("filter_log_events").paginate(
                logGroupName=f"/aws/lambda/{fn}", filterPattern=f'"{pattern}"'):
            total += len(page.get("events") or [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return 0
        raise
    return total


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-scn-images-")
    kwargs = {"Bucket": name}
    # us-east-1 is the one region where CreateBucket rejects an explicit LocationConstraint.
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
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _table(ctx, ddb) -> str:
    name = ctx.unique_name("sim2real-scn-labels-")
    ddb.create_table(TableName=name,
                     AttributeDefinitions=[{"AttributeName": "image_name", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "image_name", "KeyType": "HASH"}],
                     ProvisionedThroughput={"ReadCapacityUnits": 5, "WriteCapacityUnits": 5},
                     Tags=[{"Key": "sim2real", "Value": "reference-architectures"}])
    ctx.on_cleanup(lambda: ctx.client("dynamodb").delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _scan_count(ddb, table: str) -> int:
    total = 0
    for page in ddb.get_paginator("scan").paginate(TableName=table, Select="COUNT"):
        total += page["Count"]
    return total


def _zipped(src: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        info = zipfile.ZipInfo("index.js", date_time=(2026, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        z.writestr(info, src)
    return buf.getvalue()


def _function(ctx, lam, bucket: str, table: str) -> str:
    """The handler, with the bounded retry a fresh role needs and the log-group reap its first
    invocation will create."""
    from botocore.exceptions import ClientError

    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-scn-rekrole-")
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
            "rekognition:DetectLabels", "dynamodb:PutItem", "s3:GetObject"]}]}))
    ctx.on_cleanup(lambda: ctx.client("iam").delete_role_policy(RoleName=role,
                                                               PolicyName="inline"))
    arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    fn = ctx.unique_name("sim2real-scn-rekfn-")
    deadline = time.monotonic() + _ROLE_ASSUMABLE_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        try:
            lam.create_function(
                FunctionName=fn, Runtime="nodejs22.x", Role=arn, Handler="index.handler",
                Code={"ZipFile": _zipped(_HANDLER)}, Timeout=60,
                Environment={"Variables": {"BUCKET_NAME": bucket, "TABLE_NAME": table}},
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
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return fn


def _drop_function(ctx, fn: str) -> None:
    """delete_function does NOT remove /aws/lambda/<fn>, and a stream buffered by an invocation that
    already returned can flush after the delete and recreate it — so this is a bounded LOOP."""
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

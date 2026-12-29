"""bulk-put-items-without-table-bulk-put-grant-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-without-table-bulk-put-grant-rejected"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_IN = "input/"
_OUT = "output/"
_RUN_WAIT_S = 1500.0
_ENDED = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}
_ROWS = [
    {"pk": {"S": "gate-1"}, "size": {"N": "12"}},
    {"pk": {"S": "gate-2"}, "size": {"N": "3"}, "open": {"BOOL": True}},
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(10.0, min(want_s, left - 20.0))


def _drain_bucket(s3, bucket: str) -> None:
    """Remove every object of ``bucket`` and then the bucket itself."""
    for attempt in range(6):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(2 ** attempt)


def _drop_table(ddb, table: str) -> None:
    """Delete ``table``, waiting out a bulk run that still holds it, then wait until it is gone."""
    for attempt in range(8):
        try:
            ddb.delete_table(TableName=table)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 16))
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _finish_run(ddb, arn: str) -> None:
    """Cancel the bulk run unless it already ended, and wait for it to end."""
    state = ddb.describe_bulk_operation(BulkOperationArn=arn)[
        "BulkOperationDescription"]["BulkOperationStatus"]
    if state not in _ENDED and state != "CANCELLING":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    deadline = time.monotonic() + 120.0
    while True:
        if state in _ENDED:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the bulk run is still {state!r} after 120 s of cleanup")
        time.sleep(2)
        state = ddb.describe_bulk_operation(BulkOperationArn=arn)[
            "BulkOperationDescription"]["BulkOperationStatus"]


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; a success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused, but it succeeded: {got!r}")


def _while_lagging(fn, lagging, what: str):
    """Call ``fn`` until it returns, retrying a refusal ``lagging`` names as IAM propagation."""
    pause = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            pair = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message") or "")
            if not lagging(*pair) or attempt == 9:
                raise AssertionError(f"{what} failed with {pair!r}") from exc
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"{what} never ran")


def _policy(ops: str, bulk_table_arn: str, bucket_arn: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["dynamodb:StartBulkOperation",
                                       "dynamodb:DescribeBulkOperation"], "Resource": ops},
        {"Effect": "Allow", "Action": "dynamodb:BulkPutItems", "Resource": bulk_table_arn},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket", "s3:PutObject",
                                       "s3:AbortMultipartUpload"],
         "Resource": [bucket_arn, f"{bucket_arn}/*"]},
    ]})


def _as(ctx, keys: dict):
    return ctx.client("dynamodb", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"]})


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartBulkPutItems by a principal whose dynamodb:BulkPutItems grant names another table is
    refused with AccessDeniedException and starts nothing; the same request by a principal granted
    that table is admitted and loads every record.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Considerations.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-bpgrant-").lower()
    placement = {}
    # CreateBucket takes a LocationConstraint in every Region but us-east-1.
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _drain_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    body = "".join(json.dumps({"Item": row}) + "\n" for row in _ROWS).encode()
    s3.put_object(Bucket=bucket, Key=f"{_IN}part-0.json", Body=body)
    bucket_arn = f"arn:{partition}:s3:::{bucket}"

    table = ctx.unique_name("sim2real-bpgrant-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    ops = f"arn:{partition}:dynamodb:{ctx.region}:{ctx.account}:bulk-operation/*"
    sts = ctx.client("sts")

    def loader(grant_arn: str, session_name: str):
        """A role of its own whose BulkPutItems grant names ``grant_arn``, and its session."""
        role = ctx.unique_name("sim2real-bpgrant-")[:64]
        trust = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}]}
        role_arn = iam.create_role(
            RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
            Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
        iam.put_role_policy(RoleName=role, PolicyName="bulk-load",
                            PolicyDocument=_policy(ops, grant_arn, bucket_arn))
        ctx.on_cleanup(_teardown(
            lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="bulk-load"),
            "NoSuchEntity"))
        session = _while_lagging(
            lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name),
            lambda code, msg: code == "AccessDenied", "assuming a new role")
        arn = session["AssumedRoleUser"]["Arn"]
        want = role_arn.replace(":iam::", ":sts::").replace(":role/", ":assumed-role/")
        assert arn == f"{want}/{session_name}", (
            f"the assumed-role session ARN has {len(arn)} characters and is not the role's session")
        return _as(ctx, session["Credentials"]), arn

    # Two loaders differ only in the table their BulkPutItems grant names.
    elsewhere, session_arn = loader(f"{table_arn}-elsewhere", "bulk-elsewhere")
    granted, granted_arn = loader(table_arn, "bulk-granted")

    def start(client, token):
        return client.start_bulk_put_items(
            ClientToken=token, TableName=table,
            InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _IN,
                                  "InputFormat": "DYNAMODB_JSON"},
            OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _OUT,
                                   "OutputType": ["ERROR"]},
        )["BulkOperationDescription"]

    denial = ("AccessDeniedException",
              f"User: {session_arn} is not authorized to perform: dynamodb:BulkPutItems on "
              f"resource: {table_arn} because no identity-based policy allows the "
              f"dynamodb:BulkPutItems action")
    # A fresh session can be refused as unknown, or without its grants, before IAM propagates.
    unready = {"UnrecognizedClientException"}
    refused = None
    for attempt in range(10):
        try:
            accepted = start(elsewhere, ctx.unique_name("tok-"))
        except ClientError as exc:
            refused = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
            if refused[0] not in unready and refused != (
                    "AccessDeniedException",
                    f"User: {session_arn} is not authorized to perform: dynamodb:StartBulkOperation"
                    f" on resource: {ops[:-1]}"):
                break
            time.sleep(min(2 ** attempt, 16))
            continue
        ctx.on_cleanup(lambda op=accepted["BulkOperationArn"]: _finish_run(ddb, op))
        raise AssertionError("a bulk put into a table the caller holds no BulkPutItems grant on "
                             "was accepted")
    assert refused == denial, f"the ungranted bulk put was answered with {refused!r}"

    count = ddb.scan(TableName=table, Select="COUNT", ConsistentRead=True)["Count"]
    assert count == 0, f"the refused bulk put left {count} items in the table"
    reports = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=_OUT) for o in page.get("Contents", [])]
    assert reports == [], f"the refused bulk put wrote {len(reports)} report objects"

    granted_denial = ("AccessDeniedException", denial[1].replace(session_arn, granted_arn))
    token = ctx.unique_name("tok-")
    started = _while_lagging(lambda: start(granted, token),
                             lambda code, msg: (code, msg) == granted_denial,
                             "the same bulk put by the loader granted the table")
    arn = started["BulkOperationArn"]
    ctx.on_cleanup(lambda op=arn: _finish_run(ddb, op))
    prefix = f"arn:{partition}:dynamodb:{ctx.region}:{ctx.account}:bulk-operation/"
    assert arn.startswith(prefix) and len(arn) > len(prefix), (
        f"the start returned a handle of {len(arn)} characters that is not a bulk-operation ARN "
        f"of this account and Region")

    deadline = time.monotonic() + _cap(ctx, _RUN_WAIT_S)
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _ENDED:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the bulk run is still {desc['BulkOperationStatus']!r}")
        time.sleep(2)
    assert desc["BulkOperationStatus"] == "COMPLETED", (
        f"the granted run ended {desc['BulkOperationStatus']!r}: {desc.get('FailureCode')!r}")
    for row in _ROWS:
        got = ddb.get_item(TableName=table, Key={"pk": row["pk"]}, ConsistentRead=True).get("Item")
        assert got == row, f"item {row['pk']['S']!r} reads back as {got!r}, staged {row!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

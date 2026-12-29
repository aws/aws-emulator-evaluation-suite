"""bulk-put-items-under-table-policy-deny-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-under-table-policy-deny-rejected"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_IN = "records/"
_OUT = "results/"
_RUN_WAIT_S = 1500.0
_ENDED = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}
_ROWS = [
    {"pk": {"S": "lot-a"}, "weight": {"N": "0.5"}},
    {"pk": {"S": "lot-b"}, "weight": {"N": "1250"}, "lines": {"L": [{"S": "x"}]}},
    {"pk": {"S": "lot-c"}, "sealed": {"NULL": True}},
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
    """A table resource policy that denies one role dynamodb:BulkPutItems refuses that role's
    StartBulkPutItems with AccessDeniedException despite its identity grant, loading nothing; a role
    the policy does not name, with the same grant, loads every record.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/access-control-resource-based.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Considerations.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-bpdeny-").lower()
    placement = {}
    # CreateBucket takes a LocationConstraint in every Region but us-east-1.
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _drain_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    payload = "".join(json.dumps({"Item": row}) + "\n" for row in _ROWS).encode()
    s3.put_object(Bucket=bucket, Key=f"{_IN}batch.json", Body=payload)
    bucket_arn = f"arn:{partition}:s3:::{bucket}"

    table = ctx.unique_name("sim2real-bpdeny-")
    table_arn = f"arn:{partition}:dynamodb:{ctx.region}:{ctx.account}:table/{table}"
    ops = f"arn:{partition}:dynamodb:{ctx.region}:{ctx.account}:bulk-operation/*"

    def loader(session_name: str):
        """A role granted BulkPutItems on the table, and the ARNs of the role and its session."""
        role = ctx.unique_name("sim2real-bpdeny-")[:64]
        trust = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}]}
        role_arn = iam.create_role(
            RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
            Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
        iam.put_role_policy(RoleName=role, PolicyName="bulk-load",
                            PolicyDocument=_policy(ops, table_arn, bucket_arn))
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
        return _as(ctx, session["Credentials"]), role_arn, arn

    fenced, fenced_role, fenced_session = loader("bulk-fenced")
    allowed, _, allowed_session = loader("bulk-allowed")

    # The table is born with a policy denying the one role bulk puts, so no grant ever precedes it.
    deny = {"Version": "2012-10-17", "Statement": [{
        "Sid": "NoBulkPutForOneRole", "Effect": "Deny", "Principal": {"AWS": fenced_role},
        "Action": "dynamodb:BulkPutItems", "Resource": table_arn}]}
    created = _while_lagging(lambda: ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        ResourcePolicy=json.dumps(deny),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ), lambda code, msg: code == "ValidationException" and "Invalid principal" in msg,
        "creating the table with its resource policy")["TableDescription"]
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    assert created["TableArn"] == table_arn, (
        f"the table ARN has {len(created['TableArn'])} characters and is not the expected one")
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    def start(client, token):
        return client.start_bulk_put_items(
            ClientToken=token, TableName=table,
            InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _IN,
                                  "InputFormat": "DYNAMODB_JSON"},
            OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _OUT,
                                   "OutputType": ["ERROR"]},
        )["BulkOperationDescription"]

    def no_grant_yet(session_arn: str, action: str, resource: str) -> tuple:
        return ("AccessDeniedException",
                f"User: {session_arn} is not authorized to perform: {action} on resource: "
                f"{resource} because no identity-based policy allows the {action} action")

    # A fresh session can be unknown, or lack its identity grants, until IAM propagates them.
    lagging = {no_grant_yet(fenced_session, "dynamodb:StartBulkOperation", ops[:-1]),
               no_grant_yet(fenced_session, "dynamodb:BulkPutItems", table_arn)}
    refused = None
    for attempt in range(10):
        try:
            accepted = start(fenced, ctx.unique_name("tok-"))
        except ClientError as exc:
            refused = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
            if refused[0] != "UnrecognizedClientException" and refused not in lagging:
                break
            time.sleep(min(2 ** attempt, 16))
            continue
        ctx.on_cleanup(lambda op=accepted["BulkOperationArn"]: _finish_run(ddb, op))
        raise AssertionError("a bulk put by the role the table policy denies was accepted")
    explicit = ("AccessDeniedException",
                f"User: {fenced_session} is not authorized to perform: dynamodb:BulkPutItems on "
                f"resource: {table_arn} with an explicit deny in a resource-based policy")
    assert refused == explicit, f"the denied role's bulk put was answered with {refused!r}"

    count = ddb.scan(TableName=table, Select="COUNT", ConsistentRead=True)["Count"]
    assert count == 0, f"the refused bulk put left {count} items in the table"
    reports = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=_OUT) for o in page.get("Contents", [])]
    assert reports == [], f"the refused bulk put wrote {len(reports)} report objects"

    token = ctx.unique_name("tok-")
    started = _while_lagging(
        lambda: start(allowed, token),
        lambda code, msg: code == "UnrecognizedClientException" or (code, msg) in {
            no_grant_yet(allowed_session, "dynamodb:StartBulkOperation", ops[:-1]),
            no_grant_yet(allowed_session, "dynamodb:BulkPutItems", table_arn)},
        "the same bulk put by the role the policy does not name")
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
        f"the admitted run ended {desc['BulkOperationStatus']!r}: {desc.get('FailureCode')!r}")
    for row in _ROWS:
        got = ddb.get_item(TableName=table, Key={"pk": row["pk"]}, ConsistentRead=True).get("Item")
        assert got == row, f"item {row['pk']['S']!r} reads back as {got!r}, staged {row!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

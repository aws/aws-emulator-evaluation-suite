"""lambda-env-var-update-redirects-the-next-invoke-to-the-new-table."""

from __future__ import annotations

import io
import json
import time
import zipfile

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "lambda-env-var-update-redirects-the-next-invoke-to-the-new-table"
GROUP = "config-propagation"
SERVICES = ["dynamodb", "lambda"]

# Inlined rather than referenced as a CDK asset: an asset reference points at a bootstrap bucket
# that does not exist here, and fails with a NoSuchKey that reads like a fidelity gap.
_HANDLER = """
import os
import boto3


def handler(event, context):
    table = os.environ["VALIDATION_TABLE"]
    ddb = boto3.client("dynamodb")
    ddb.put_item(
        TableName=table,
        Item={"id": {"S": event["id"]}, "status": {"S": "VALIDATED"}},
    )
    got = ddb.get_item(
        TableName=table, Key={"id": {"S": event["id"]}}, ConsistentRead=True
    )
    return {"table": table, "found": "Item" in got}
"""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """Repointing the env var that names a DynamoDB table changes where the NEXT invoke writes, and
    only that: an item written before the repoint stays in the old table, and the next write lands
    only in the new one.
    """
    ddb = ctx.client("dynamodb")
    lam = ctx.client("lambda")

    old_table = _make_table(ctx, ddb, "sim2real-scn-validation-old-")
    new_table = _make_table(ctx, ddb, "sim2real-scn-validation-new-")
    role_arn = _make_role(ctx)

    fn = ctx.unique_name("sim2real-scn-validator-")
    _create_function_when_role_assumable(
        lam,
        FunctionName=fn,
        Runtime="python3.12",
        Role=role_arn,
        Handler="index.handler",
        Code={"ZipFile": _zip(_HANDLER)},
        Timeout=30,
        Environment={"Variables": {"VALIDATION_TABLE": old_table}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _delete_function(ctx, fn))
    _poll_until(
        lambda: lam.get_function(FunctionName=fn)["Configuration"]["State"],
        lambda s: s == "Active",
        timeout_s=180.0,
        interval_s=3.0,
        description=f"function {fn} reaches Active",
    )

    # --- baseline: the function writes to the OLD table. The bounded retry is here rather than on
    #     create_role because IAM propagation is only observable at first USE of the permission.
    first = _invoke_with_iam_retry(lam, fn, {"id": "REQ-1"})
    assert first["table"] == old_table, (
        f"the baseline invoke reported table {first['table']!r}, expected {old_table!r}"
    )
    assert first["found"] is True, (
        f"the handler could not read back its own write: {first!r}"
    )
    assert _ids(ddb, old_table) == ["REQ-1"], (
        f"the old table should hold exactly the baseline item, holds {_ids(ddb, old_table)!r}"
    )
    assert _ids(ddb, new_table) == [], (
        f"the new table must be empty before the repoint, holds {_ids(ddb, new_table)!r}"
    )

    # --- the act: repoint the env var, and wait for the update to be observable.
    lam.update_function_configuration(
        FunctionName=fn, Environment={"Variables": {"VALIDATION_TABLE": new_table}}
    )
    cfg = _poll_until(
        lambda: lam.get_function_configuration(FunctionName=fn),
        lambda c: c.get("LastUpdateStatus") == "Successful",
        timeout_s=180.0,
        interval_s=3.0,
        description=f"function {fn} reports LastUpdateStatus Successful",
    )
    assert cfg["Environment"]["Variables"] == {"VALIDATION_TABLE": new_table}, (
        f"the environment must be REPLACED, not merged: {cfg['Environment']['Variables']!r}"
    )

    # --- the effect: the next invoke writes to the new table, and the old table does not move.
    second = _invoke_with_iam_retry(lam, fn, {"id": "REQ-2"})
    assert second["table"] == new_table, (
        f"after the repoint the handler still read {second['table']!r}; the updated environment did "
        f"not reach the execution environment"
    )
    assert _poll_ids(ddb, new_table, ["REQ-2"]) == ["REQ-2"], (
        f"the new table should hold exactly the post-repoint item, holds {_ids(ddb, new_table)!r}"
    )
    assert _ids(ddb, old_table) == ["REQ-1"], (
        f"the old table gained or lost items after the repoint: {_ids(ddb, old_table)!r} -- the "
        f"function is still writing to it"
    )


def _zip(source: str) -> bytes:
    """A deployment package built in memory, so no asset upload and no bootstrap bucket."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _make_table(ctx, ddb, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_table(ctx, name))
    _poll_until(
        lambda: ddb.describe_table(TableName=name)["Table"]["TableStatus"],
        lambda s: s == "ACTIVE",
        timeout_s=180.0,
        interval_s=3.0,
        description=f"table {name} reaches ACTIVE",
    )
    return name


def _make_role(ctx) -> str:
    """An execution role that may write DynamoDB and log.

    No API reports that a policy has become effective, so there is no condition to poll here:
    create_function retries while the role is not yet assumable, and the bounded AccessDenied retry
    at first use is what makes the check correct.
    """
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-scn-lambda-role-")
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, role))
    iam.attach_role_policy(
        RoleName=role,
        PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    )
    iam.put_role_policy(
        RoleName=role,
        PolicyName="ddb",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["dynamodb:PutItem", "dynamodb:GetItem"],
                        "Resource": "*",
                    }
                ],
            }
        ),
    )
    return arn


def _invoke_with_iam_retry(lam, fn: str, payload: dict) -> dict:
    """Invoke synchronously, retrying only while the failure is IAM propagation.

    A single async invoke does not self-heal the way an event-source mapping does, so the retry has
    to live here, at the first use of the role's permissions.
    """
    deadline = time.monotonic() + 120.0
    last = None
    while time.monotonic() < deadline:
        resp = lam.invoke(
            FunctionName=fn, InvocationType="RequestResponse", Payload=json.dumps(payload).encode()
        )
        body = resp["Payload"].read().decode()
        if "FunctionError" not in resp:
            return json.loads(body)
        last = body
        if "AccessDenied" not in body and "AccessDeniedException" not in body:
            break
        time.sleep(4.0)
    raise AssertionError(f"invoking {fn} with {payload!r} failed: {last!r}")


def _ids(ddb, table: str) -> list[str]:
    """Every stored id, paginated -- one Scan page is not the table."""
    ids: list[str] = []
    kwargs: dict = {"TableName": table, "ProjectionExpression": "id"}
    while True:
        resp = ddb.scan(**kwargs)
        ids.extend(i["id"]["S"] for i in resp.get("Items") or [])
        if "LastEvaluatedKey" not in resp:
            return sorted(ids)
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]


def _poll_ids(ddb, table: str, expected: list[str]) -> list[str]:
    """Poll to the expected id set: Scan is eventually consistent on real AWS."""
    return _poll_until(
        lambda: _ids(ddb, table),
        lambda got: got == expected,
        timeout_s=60.0,
        interval_s=2.0,
        description=f"{table} holds ids {expected!r}",
    )



def _create_function_when_role_assumable(lam, **kwargs) -> None:
    """create_function, retrying only while Lambda refuses the fresh role as not yet assumable.

    IAM propagation has no API to poll; Lambda's `InvalidParameterValueException: The role defined
    for the function cannot be assumed by Lambda` is the observable condition, so the wait is here.
    """
    deadline = time.monotonic() + 120.0
    last = None
    while time.monotonic() < deadline:
        try:
            lam.create_function(**kwargs)
            return
        except lam.exceptions.InvalidParameterValueException as exc:
            if "cannot be assumed" not in str(exc):
                raise
            last = exc
        time.sleep(3.0)
    raise AssertionError(f"the role never became assumable by Lambda within 120s: {last}")


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _delete_table(ctx, table: str) -> None:
    try:
        ctx.client("dynamodb").delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_function(ctx, fn: str) -> None:
    try:
        ctx.client("lambda").delete_function(FunctionName=fn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    # Lambda creates /aws/lambda/<name> implicitly, and a buffered log flush can recreate the group
    # seconds after this delete, so one delete is not a teardown -- reap until it stays gone.
    _reap_log_group(ctx.client("logs"), f"/aws/lambda/{fn}")


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                     budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                    f"log group {name} still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _delete_role(ctx, role: str) -> None:
    iam = ctx.client("iam")
    try:
        for policy in iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=role, PolicyArn=policy["PolicyArn"])
        for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=name)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

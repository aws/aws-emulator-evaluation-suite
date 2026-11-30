"""table-arn-read-grant-does-not-reach-its-gsi-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "table-arn-read-grant-does-not-reach-its-gsi-denied"
GROUP = "identity-policy-enforcement"
SERVICES = ["dynamodb", "iam", "sts"]

READS = ["dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan"]
GSI = "by-colour"
POLICY = "reader"
TAG = [{"Key": "sim2real", "Value": "table-arn-grant-gsi"}]


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, shortened to the runner's remaining time less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _masked(msg: str, parts: dict[str, str]) -> str:
    """msg with each run-specific value replaced by its placeholder, in the order given."""
    for value, placeholder in parts.items():
        msg = msg.replace(value, placeholder)
    return msg


def _first_success(fn, budget_s: float, what: str):
    """fn() retried while a new role propagates: at most 10 tries, backing off."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDenied", "AccessDeniedException") or attempt == 9:
                raise
            if time.monotonic() + pause > deadline:
                raise AssertionError(f"{what} still refused with {code} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"{what} never succeeded")


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120})


def _drop_role(iam, role: str) -> None:
    for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName=POLICY),
                 lambda: iam.delete_role(RoleName=role)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Read actions granted on a table's ARN alone serve the base table but deny Query and Scan
    on its global secondary index; a twin role also granted table/index/* reads the index.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/read-only-permissions-on-table-items.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    table = ctx.unique_name("sim2real-xsvc-gsiacl-")

    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "colour", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": GSI, "KeySchema": [{"AttributeName": "colour", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "ALL"}}],
        Tags=TAG,
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{table}"
    index_arn = f"{table_arn}/index/{GSI}"
    ddb.put_item(TableName=table, Item={"id": {"S": "w1"}, "colour": {"S": "teal"}})

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    readers = {}
    for label, resources in (("table-only", [table_arn]),
                             ("with-index", [table_arn, f"{table_arn}/index/*"])):
        role = ctx.unique_name(f"sim2real-xsvc-gsiacl-{label}-")
        iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=TAG)
        ctx.on_cleanup(lambda r=role: _drop_role(iam, r))
        doc = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": READS, "Resource": resources}]}
        iam.put_role_policy(RoleName=role, PolicyName=POLICY, PolicyDocument=json.dumps(doc))
        arn = f"arn:aws:iam::{ctx.account}:role/{role}"
        assumed = _first_success(
            lambda a=arn: sts.assume_role(RoleArn=a, RoleSessionName="gsi-reader"),
            _budget_s(ctx, 120.0), f"AssumeRole on the {label} role")
        creds = assumed["Credentials"]
        readers[label] = (ctx.client("dynamodb", creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"]}), assumed["AssumedRoleUser"]["Arn"])

    narrow, principal = readers["table-only"]
    wide, _ = readers["with-index"]
    on_index = {"TableName": table, "IndexName": GSI, "KeyConditionExpression": "colour = :c",
                "ExpressionAttributeValues": {":c": {"S": "teal"}}}

    base = _first_success(
        lambda: narrow.query(TableName=table, KeyConditionExpression="id = :i",
                             ExpressionAttributeValues={":i": {"S": "w1"}}, ConsistentRead=True),
        _budget_s(ctx, 150.0), "Query on the base table through the table-only role")
    assert [i["colour"]["S"] for i in base["Items"]] == ["teal"], (
        f"base-table Query through the table-only role returned {base['Items']!r}")

    deadline = time.monotonic() + _budget_s(ctx, 150.0)
    hits = _first_success(lambda: wide.query(**on_index), _budget_s(ctx, 150.0),
                          "index Query through the role granted table/index/*")["Items"]
    while not hits:
        assert time.monotonic() < deadline, "the index never served the written item"
        time.sleep(2)
        hits = wide.query(**on_index)["Items"]
    assert [i["id"]["S"] for i in hits] == ["w1"], (
        f"index Query through the role granted table/index/* returned {hits!r}")

    for action, call in (("Query", lambda: narrow.query(**on_index)),
                         ("Scan", lambda: narrow.scan(TableName=table, IndexName=GSI))):
        code, msg = _refusal(call)
        masked = _masked(msg, {principal: "<session>", index_arn: "<index>"})
        want = (f"User: <session> is not authorized to perform: dynamodb:{action} on resource: "
                f"<index> because no identity-based policy allows the dynamodb:{action} action")
        assert (code, masked) == ("AccessDeniedException", want), (
            f"index {action} through the table-only role gave {code} {masked!r} (session and "
            f"index ARNs masked), expected AccessDeniedException {want!r}")

    scanned = narrow.scan(TableName=table, ConsistentRead=True)["Items"]
    assert [i["id"]["S"] for i in scanned] == ["w1"], (
        f"after the index refusals a base-table Scan through the same role returned {scanned!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""table-scoped-read-only-role-write-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "table-scoped-read-only-role-write-denied"
GROUP = "identity-policy-enforcement"
SERVICES = ["dynamodb", "iam", "sts"]

READ_ACTIONS = ["dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan"]
TAG = [{"Key": "sim2real", "Value": "table-scoped-read-only-role"}]


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, shortened to the runner's remaining time less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _gone_ok(undo, *codes: str):
    """A cleanup running undo(); only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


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


def _until_granted(fn, budget_s: float, what: str):
    """fn() retried while the new role's grant propagates: at most 10 tries, backing off."""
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
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"{what} never succeeded")


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120})


def _drop_role(iam, role: str, policy: str) -> None:
    _gone_ok(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _k(pk: str, sk: str) -> dict:
    return {"pk": {"S": pk}, "sk": {"S": sk}}


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A role allowed only GetItem, BatchGetItem, Query and Scan on one table ARN reads that table
    through all four, while PutItem, UpdateItem and DeleteItem on it are denied and change nothing.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/read-only-permissions-on-table-items.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    table = ctx.unique_name("sim2real-xsvc-ro-")
    role = ctx.unique_name("sim2real-xsvc-ro-role-")
    policy_name = "table-read-only"

    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"},
                              {"AttributeName": "sk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"},
                   {"AttributeName": "sk", "KeyType": "RANGE"}],
        Tags=TAG,
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{table}"

    seeded = {"a": "first", "b": "second"}
    for sk, note in seeded.items():
        ddb.put_item(TableName=table, Item={**_k("orders", sk), "note": {"S": note}})

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=TAG)
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy_name))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": READ_ACTIONS, "Resource": table_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName=policy_name, PolicyDocument=json.dumps(grant))

    role_arn = f"arn:aws:iam::{ctx.account}:role/{role}"
    assumed = _until_granted(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="read-only-reader"),
        _budget_s(ctx, 120.0), "AssumeRole on the new role")
    creds = assumed["Credentials"]
    reader = ctx.client("dynamodb", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    principal = assumed["AssumedRoleUser"]["Arn"]

    got = _until_granted(
        lambda: reader.get_item(TableName=table, Key=_k("orders", "a"), ConsistentRead=True),
        _budget_s(ctx, 120.0), "GetItem through the read-only role")
    assert got.get("Item", {}).get("note") == {"S": "first"}, (
        f"GetItem through the role returned {got.get('Item')!r}, expected note 'first'")

    batch = reader.batch_get_item(RequestItems={table: {
        "Keys": [_k("orders", "a"), _k("orders", "b")], "ConsistentRead": True}})
    notes = sorted(i["note"]["S"] for i in batch["Responses"].get(table, []))
    assert notes == ["first", "second"] and not batch.get("UnprocessedKeys"), (
        f"BatchGetItem through the role returned notes {notes!r}, "
        f"unprocessed {batch.get('UnprocessedKeys')!r}")

    q = reader.query(TableName=table, KeyConditionExpression="pk = :p",
                     ExpressionAttributeValues={":p": {"S": "orders"}}, ConsistentRead=True)
    q_sks = [i["sk"]["S"] for i in q["Items"]]
    assert q_sks == ["a", "b"], f"Query through the role returned sort keys {q_sks!r}"

    s = reader.scan(TableName=table, ConsistentRead=True)
    s_sks = sorted(i["sk"]["S"] for i in s["Items"])
    assert s_sks == ["a", "b"], f"Scan through the role returned sort keys {s_sks!r}"

    writes = {
        "PutItem": lambda: reader.put_item(
            TableName=table, Item={**_k("orders", "c"), "note": {"S": "third"}}),
        "UpdateItem": lambda: reader.update_item(
            TableName=table, Key=_k("orders", "a"), UpdateExpression="SET note = :n",
            ExpressionAttributeValues={":n": {"S": "changed"}}),
        "DeleteItem": lambda: reader.delete_item(TableName=table, Key=_k("orders", "b")),
    }
    for action, call in writes.items():
        code, msg = _refusal(call)
        masked = _masked(msg, {principal: "<session>", table_arn: "<table>"})
        want = (f"User: <session> is not authorized to perform: dynamodb:{action} on resource: "
                f"<table> because no identity-based policy allows the dynamodb:{action} action")
        assert (code, masked) == ("AccessDeniedException", want), (
            f"{action} through the read-only role gave {code} {masked!r} (session and table ARNs "
            f"masked), expected AccessDeniedException {want!r}")

    after = ddb.scan(TableName=table, ConsistentRead=True)["Items"]
    state = sorted((i["sk"]["S"], i["note"]["S"]) for i in after)
    assert state == [("a", "first"), ("b", "second")], (
        f"after the three denied writes the table holds {state!r}, expected the two seeded items")

    ddb.put_item(TableName=table, Item={**_k("orders", "c"), "note": {"S": "third"}})
    seen = reader.get_item(TableName=table, Key=_k("orders", "c"), ConsistentRead=True)
    assert seen.get("Item", {}).get("note") == {"S": "third"}, (
        f"an item written by the table owner reads back through the role as {seen.get('Item')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

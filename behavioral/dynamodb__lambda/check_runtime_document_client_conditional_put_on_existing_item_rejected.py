"""runtime-document-client-conditional-put-on-existing-item-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runtime-document-client-conditional-put-on-existing-item-rejected"
GROUP = "runtime-sdk"
SERVICES = ["dynamodb", "lambda"]

_HANDLER = r"""
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { DynamoDBDocumentClient, PutCommand } from "@aws-sdk/lib-dynamodb";

const doc = DynamoDBDocumentClient.from(new DynamoDBClient({}));

export const handler = async (event) => {
  try {
    await doc.send(new PutCommand({
      TableName: process.env.TABLE,
      Item: { PK: event.pk, SK: event.sk, data: { x: event.x } },
      ConditionExpression: "attribute_not_exists(PK)",
    }));
    return { stored: true };
  } catch (err) {
    return { stored: false, error: err.name, message: err.message };
  }
};
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise if it keeps returning."""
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
                raise AssertionError(f"log group {name!r} still present after {budget_s}s")
            time.sleep(interval_s)


def _wait_budget(ctx, floor_s: float = 60.0) -> float:
    """How long a wait may run: the runner's remaining time less a margin, at least ``floor_s``."""
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - 60.0)


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("index.mjs", source)
    return buf.getvalue()


def _create_function_when_role_usable(lam, **kwargs) -> dict:
    """CreateFunction, retried only while Lambda reports it cannot yet assume the new role."""
    pause = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            retryable = (err["Code"] == "InvalidParameterValueException"
                         and "cannot be assumed" in err["Message"])
            if not retryable or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    raise AssertionError("unreachable")


def _put(lam, fn: str, pk: str, sk: str, x: int, *, settle: bool = False) -> dict:
    """One conditional PutCommand inside the function; ``settle`` retries an IAM-propagation denial."""
    pause = 2.0
    for attempt in range(10 if settle else 1):
        resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"pk": pk, "sk": sk, "x": x}).encode())
        out = json.loads(resp["Payload"].read())
        assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
            f"Invoke answered {resp['StatusCode']!r} {resp.get('FunctionError')!r}: {out!r}")
        if out.get("error") != "AccessDeniedException" or attempt == 9 or not settle:
            return out
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    raise AssertionError("unreachable")


def _read(ddb, table: str, sk: str):
    return ddb.get_item(TableName=table, Key={"PK": {"S": "p"}, "SK": {"S": sk}},
                        ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A runtime document-client PutCommand with attribute_not_exists(PK) is refused with
    ConditionalCheckFailedException on a stored key and leaves the item as it was, while the same put
    succeeds on an absent key and on the original key once that item is removed.
    """
    ddb = ctx.client("dynamodb")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    table = ctx.unique_name("sim2real-xsvc-docput-")
    role = ctx.unique_name("sim2real-xsvc-docput-role-")
    fn = ctx.unique_name("sim2real-xsvc-docput-fn-")

    table_arn = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "PK", "AttributeType": "S"},
                              {"AttributeName": "SK", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "PK", "KeyType": "HASH"},
                   {"AttributeName": "SK", "KeyType": "RANGE"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(
        lambda: (ddb.delete_table(TableName=table),
                 ddb.get_waiter("table_not_exists").wait(
                     TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})),
        "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:dynamodb:{ctx.region}:{ctx.account}:table/{table}",
                        table_arn), f"CreateTable returned TableArn of unexpected shape: {table_arn!r}"
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": int(_wait_budget(ctx) // 2)})
    original = {"PK": {"S": "p"}, "SK": {"S": "s"}, "data": {"M": {"x": {"N": "1"}}}}
    ddb.put_item(TableName=table, Item=original)

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{role}", role_arn), (
        f"CreateRole returned an Arn of unexpected shape: {role_arn!r}")
    iam.put_role_policy(
        RoleName=role, PolicyName="put-own-table",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="put-own-table"), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _create_function_when_role_usable(
        lam, FunctionName=fn, Runtime="nodejs22.x", Handler="index.handler", Role=role_arn,
        Code={"ZipFile": _package(_HANDLER)}, Timeout=15, MemorySize=256,
        Environment={"Variables": {"TABLE": table}}, Tags={"sim2real": CHECK},
    )["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:lambda:{ctx.region}:{ctx.account}:function:{fn}",
                        fn_arn), f"CreateFunction returned FunctionArn of unexpected shape: {fn_arn!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": int(_wait_budget(ctx) // 2)})

    control = _put(lam, fn, "p", "n", 2, settle=True)
    assert control == {"stored": True}, f"the put on an absent key was not stored: {control!r}"
    assert _read(ddb, table, "n") == {"PK": {"S": "p"}, "SK": {"S": "n"},
                                      "data": {"M": {"x": {"N": "2"}}}}, (
        f"the absent-key put left {_read(ddb, table, 'n')!r}")

    refused = _put(lam, fn, "p", "s", 2)
    got = (refused.get("stored"), refused.get("error"), refused.get("message"))
    assert got == (False, "ConditionalCheckFailedException", "The conditional request failed"), (
        f"the conditional put on a stored key answered {refused!r}")
    after = _read(ddb, table, "s")
    assert after == original, f"the refused put changed the stored item to {after!r}"

    ddb.delete_item(TableName=table, Key={"PK": {"S": "p"}, "SK": {"S": "s"}})
    retried = _put(lam, fn, "p", "s", 2)
    assert retried == {"stored": True}, f"the same put after the item was removed answered {retried!r}"
    final = _read(ddb, table, "s")
    assert final == {"PK": {"S": "p"}, "SK": {"S": "s"}, "data": {"M": {"x": {"N": "2"}}}}, (
        f"after the accepted put the item reads {final!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

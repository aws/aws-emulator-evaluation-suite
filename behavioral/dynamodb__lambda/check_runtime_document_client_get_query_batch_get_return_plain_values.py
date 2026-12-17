"""runtime-document-client-get-query-batch-get-return-plain-values."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runtime-document-client-get-query-batch-get-return-plain-values"
GROUP = "runtime-sdk"
SERVICES = ["dynamodb", "lambda"]

_HANDLER = r"""
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, sep } from "node:path";
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import {
  BatchGetCommand, DynamoDBDocumentClient, GetCommand, QueryCommand,
} from "@aws-sdk/lib-dynamodb";

const doc = DynamoDBDocumentClient.from(new DynamoDBClient({}));

function packageVersion() {
  const req = createRequire(import.meta.url);
  let dir = dirname(req.resolve("@aws-sdk/lib-dynamodb"));
  while (!dir.endsWith(join("@aws-sdk", "lib-dynamodb")) && dir !== sep) dir = dirname(dir);
  return JSON.parse(readFileSync(join(dir, "package.json"), "utf8")).version;
}

export const handler = async () => {
  const table = process.env.TABLE;
  const key = { PK: "p", SK: "s" };
  try {
    const got = await doc.send(new GetCommand({ TableName: table, Key: key, ConsistentRead: true }));
    const queried = await doc.send(new QueryCommand({
      TableName: table, KeyConditionExpression: "PK = :pk",
      ExpressionAttributeValues: { ":pk": "p" }, ConsistentRead: true,
    }));
    const batch = await doc.send(new BatchGetCommand({
      RequestItems: { [table]: { Keys: [key], ConsistentRead: true } },
    }));
    return {
      get: got.Item ?? null,
      query: queried.Items ?? null,
      batch: (batch.Responses ?? {})[table] ?? null,
      unprocessed: batch.UnprocessedKeys ?? null,
      version: packageVersion(),
    };
  } catch (err) {
    return { error: err.name, message: err.message };
  }
};
"""

_ITEM = {"PK": "p", "SK": "s", "data": {"x": 1}}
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


def _budget(ctx, floor_s: float = 60.0) -> float:
    """Seconds a wait may take: what the runner leaves, less a margin, never below ``floor_s``."""
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - 60.0)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("index.mjs", source)
    return buf.getvalue()


def _create_function(ctx, lam, **kwargs) -> dict:
    """CreateFunction, retried only while Lambda cannot yet assume the newly created role."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "cannot be assumed" not in err[
                "Message"
            ] or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _invoke(lam, name: str) -> dict:
    """Invoke synchronously, retrying only while the role's inline policy is still propagating."""
    delay = 2.0
    for attempt in range(10):
        resp = lam.invoke(FunctionName=name, Payload=b"{}")
        body = json.loads(resp["Payload"].read())
        assert resp["StatusCode"] == 200, f"Invoke answered StatusCode {resp['StatusCode']!r}"
        assert "FunctionError" not in resp, f"handler failed: {resp.get('FunctionError')!r} {body!r}"
        if body.get("error") != "AccessDeniedException" or attempt == 9:
            return body
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """The document client a nodejs22.x runtime ships returns one stored item as plain values from
    GetCommand, QueryCommand and BatchGetCommand alike, with no SDK in the deployment package.
    """
    ddb = ctx.client("dynamodb")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    table = ctx.unique_name("sim2real-xsvc-docread-")
    role = ctx.unique_name("sim2real-xsvc-docread-role-")
    fn = ctx.unique_name("sim2real-xsvc-docread-fn-")

    created = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "PK", "AttributeType": "S"},
                              {"AttributeName": "SK", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "PK", "KeyType": "HASH"},
                   {"AttributeName": "SK", "KeyType": "RANGE"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]
    ctx.on_cleanup(_teardown(
        lambda: (ddb.delete_table(TableName=table),
                 ddb.get_waiter("table_not_exists").wait(
                     TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})),
        "ResourceNotFoundException"))
    table_arn = created["TableArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:dynamodb:{ctx.region}:{ctx.account}:table/{table}",
                        table_arn), f"CreateTable returned TableArn of unexpected shape: {table_arn!r}"
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": int(_budget(ctx) // 2)})
    ddb.put_item(TableName=table, Item={"PK": {"S": "p"}, "SK": {"S": "s"},
                                         "data": {"M": {"x": {"N": "1"}}}})

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{role}", role_arn), (
        f"CreateRole returned an Arn of unexpected shape: {role_arn!r}")
    iam.put_role_policy(
        RoleName=role, PolicyName="read-own-table",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Resource": table_arn,
            "Action": ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:BatchGetItem"]}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-own-table"), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _create_function(
        ctx, lam, FunctionName=fn, Runtime="nodejs22.x", Handler="index.handler", Role=role_arn,
        Code={"ZipFile": _zip(_HANDLER)}, Timeout=15, MemorySize=256,
        Environment={"Variables": {"TABLE": table}}, Tags={"sim2real": CHECK},
    )["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:lambda:{ctx.region}:{ctx.account}:function:{fn}",
                        fn_arn), f"CreateFunction returned FunctionArn of unexpected shape: {fn_arn!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": int(_budget(ctx) // 2)})

    out = _invoke(lam, fn)
    assert "error" not in out, f"the document client call failed: {out!r}"
    assert out["get"] == _ITEM, f"GetCommand Item was {out['get']!r}, expected {_ITEM!r}"
    assert out["query"] == [_ITEM], f"QueryCommand Items were {out['query']!r}, expected [{_ITEM!r}]"
    assert out["batch"] == [out["get"]], (
        f"BatchGetCommand Responses[table] was {out['batch']!r}, expected [GetCommand Item]")
    assert out["unprocessed"] == {}, f"BatchGetCommand left UnprocessedKeys {out['unprocessed']!r}"
    assert re.fullmatch(r"3\.\d+\.\d+", str(out["version"])), (
        f"runtime lib-dynamodb package.json version {out['version']!r} is not a 3.x semver")

    stored = ddb.get_item(TableName=table, Key={"PK": {"S": "p"}, "SK": {"S": "s"}},
                          ConsistentRead=True)["Item"]
    assert stored == {"PK": {"S": "p"}, "SK": {"S": "s"}, "data": {"M": {"x": {"N": "1"}}}}, (
        f"the table holds {stored!r}, not the typed item the plain values were read from")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

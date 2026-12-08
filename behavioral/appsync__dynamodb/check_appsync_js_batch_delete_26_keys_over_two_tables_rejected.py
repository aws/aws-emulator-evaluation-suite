"""appsync-js-batch-delete-26-keys-over-two-tables-rejected."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-batch-delete-26-keys-over-two-tables-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

_SDL = """
type Query { noop: String }
type Mutation { purge(left: [ID!]!, right: [ID!]!): AWSJSON }
schema { query: Query mutation: Mutation }
"""

# One BatchDeleteItem request spanning both tables; @@LEFT@@ and @@RIGHT@@ become table names.
_HANDLER = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: 'BatchDeleteItem',
    tables: {
      '@@LEFT@@': ctx.args.left.map((v) => util.dynamodb.toMapValues({ pk: v })),
      '@@RIGHT@@': ctx.args.right.map((v) => util.dynamodb.toMapValues({ pk: v })),
    },
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.data;
}
"""

_DOC = "mutation P($l: [ID!]!, $r: [ID!]!) { purge(left: $l, right: $r) }"
_PER_SIDE = 13


def _quietly_gone(delete, *missing):
    """A teardown that raises unless the delete succeeds or answers one of ``missing``."""

    def undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return undo


def _until(probe, accept, label, limit_s=150.0, pause_s=2.0):
    """Call ``probe`` until ``accept`` holds for its answer; raise with the last answer otherwise."""
    stop = time.monotonic() + limit_s
    while True:
        seen = probe()
        if accept(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: still {seen!r} after {limit_s:.0f}s")
        time.sleep(pause_s)


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _without_request_id(message):
    """The DynamoDB error text without its per-call request id and client attempt count."""
    message = re.sub(r" \(SDK Attempt Count: \d+\)$", "", message)
    return re.sub(r", Request ID: [^)]*\)", ")", message)


def _stored(ddb, wanted):
    """``{table: ids still present}`` for ``{table: ids}``, read by strongly consistent BatchGetItem."""
    found = {t: set() for t in wanted}
    pending = {t: {"Keys": [{"pk": {"S": i}} for i in ids], "ConsistentRead": True}
               for t, ids in wanted.items()}
    for attempt in range(6):
        out = ddb.batch_get_item(RequestItems=pending)
        for t, items in out["Responses"].items():
            found[t] |= {it["pk"]["S"] for it in items}
        pending = out.get("UnprocessedKeys") or {}
        if not pending:
            return found
        time.sleep(0.5 * 2 ** attempt)
    raise AssertionError(f"BatchGetItem left keys unprocessed: {pending!r}")


def _seed(ddb, table, ids):
    pending = {table: [{"PutRequest": {"Item": {"pk": {"S": i}, "tag": {"S": "seeded"}}}}
                       for i in ids]}
    for attempt in range(6):
        pending = ddb.batch_write_item(RequestItems=pending).get("UnprocessedItems") or {}
        if not pending:
            return
        time.sleep(0.5 * 2 ** attempt)
    raise AssertionError(f"seeding {table} left writes unprocessed: {pending!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The 25-key BatchDeleteItem limit counts keys across every table in the request: 13 keys in
    each of two tables are refused and delete nothing, while 12 plus 13 delete exactly those items.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-batch-delete-item.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_BatchWriteItem.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    tables = []
    for side in ("l", "r"):
        name = ctx.unique_name(f"sim2real-xsvc-bd2{side}-")
        arn = ddb.create_table(
            TableName=name, BillingMode="PAY_PER_REQUEST", Tags=marker,
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        )["TableDescription"]["TableArn"]
        ctx.on_cleanup(_quietly_gone(lambda n=name: ddb.delete_table(TableName=n),
                                     "ResourceNotFoundException"))
        tables.append((name, arn))
    for name, _ in tables:
        ddb.get_waiter("table_exists").wait(TableName=name,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    (left, left_arn), (right, right_arn) = tables

    role = ctx.unique_name("sim2real-xsvc-bd2-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=marker,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_quietly_gone(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="delete-both", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:BatchWriteItem",
            "Resource": [left_arn, right_arn]}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-bd2-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_quietly_gone(lambda: appsync.delete_graphql_api(apiId=api_id),
                                 "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    schema = _until(lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                    lambda s: s in ("SUCCESS", "FAILED"), "schema creation")
    assert schema == "SUCCESS", f"schema creation ended in {schema!r}"

    source = ctx.unique_name("bd2").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=source, type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": left, "awsRegion": ctx.region})
    code = _HANDLER.replace("@@LEFT@@", left).replace("@@RIGHT@@", right)
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="purge",
                            dataSourceName=source, code=code,
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url, route = ctx.endpoint_route(api["uris"]["GRAPHQL"])
    headers = {"x-api-key": api_key, **route}

    def purge(lhs, rhs):
        answer = requests.post(url, json={"query": _DOC, "variables": {"l": lhs, "r": rhs}},
                               headers=headers, timeout=30, verify=ctx.http_verify)
        assert answer.status_code == 200, (
            f"GraphQL answered HTTP {answer.status_code}: {answer.text[:300]}")
        return answer.json()

    lhs = [f"l{n:02d}" for n in range(_PER_SIDE)]
    rhs = [f"r{n:02d}" for n in range(_PER_SIDE)]
    _seed(ddb, left, lhs)
    _seed(ddb, right, rhs)
    everything = {left: lhs, right: rhs}
    assert _stored(ddb, everything) == {left: set(lhs), right: set(rhs)}, "seeding fell short"

    # The role reaches AppSync only once IAM propagates; a batch on absent keys deletes nothing.
    _until(lambda: purge(["absent-l"], ["absent-r"]), lambda b: not b.get("errors"),
           "a clean answer once the data source role takes effect", limit_s=180.0)

    refused = purge(lhs, rhs)
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"13 plus 13 keys answered {len(errors)} errors: {refused!r}"
    got = (errors[0].get("errorType"), _without_request_id(errors[0].get("message") or ""))
    want = ("DynamoDB:DynamoDbException",
            "Too many items requested for the BatchWriteItem call "
            "(Service: DynamoDb, Status Code: 400)")
    assert got == want, f"13 plus 13 keys: expected {want!r}, got {got!r}"
    assert (refused.get("data") or {}).get("purge") is None, (
        f"the refused batch still returned data {refused.get('data')!r}")
    kept = _stored(ddb, everything)
    assert kept == {left: set(lhs), right: set(rhs)}, (
        f"the refused batch deleted items; {len(kept[left])} and {len(kept[right])} remain")

    accepted = purge(lhs[1:], rhs)
    assert not accepted.get("errors"), f"12 plus 13 keys answered {accepted.get('errors')!r}"
    data = json.loads(accepted["data"]["purge"])
    assert [k["pk"] for k in data[left]] == lhs[1:] and [k["pk"] for k in data[right]] == rhs, (
        f"the 25-key batch echoed {data!r}")
    kept = _stored(ddb, everything)
    assert (kept[left], kept[right]) == ({lhs[0]}, set()), (
        f"after the 25-key batch the tables hold {sorted(kept[left])!r} and {sorted(kept[right])!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

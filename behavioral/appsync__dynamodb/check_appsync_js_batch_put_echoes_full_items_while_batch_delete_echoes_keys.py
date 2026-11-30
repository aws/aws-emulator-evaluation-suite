"""appsync-js-batch-put-echoes-full-items-while-batch-delete-echoes-keys."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-batch-put-echoes-full-items-while-batch-delete-echoes-keys"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """schema { query: Query mutation: Mutation }
type Query { noop: String }
type Mutation {
  stash(ids: [String!]!, note: String!): AWSJSON
  unstash(ids: [String!]!): AWSJSON
}
"""

# @@A@@ and @@B@@ become the two table names; each batch spans both tables.
STASH = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const { ids, note } = ctx.args;
  return {
    operation: 'BatchPutItem',
    tables: {
      '@@A@@': ids.map((id, i) => util.dynamodb.toMapValues({ pk: id, note, rank: i + 1 })),
      '@@B@@': ids.map((id) => util.dynamodb.toMapValues({ pk: id, flags: ['x', 'y'] })),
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

UNSTASH = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const keys = ctx.args.ids.map((id) => util.dynamodb.toMapValues({ pk: id }));
  return { operation: 'BatchDeleteItem', tables: { '@@A@@': keys, '@@B@@': keys } };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.data;
}
"""

STASH_Q = "mutation S($ids: [String!]!, $note: String!) { stash(ids: $ids, note: $note) }"
UNSTASH_Q = "mutation U($ids: [String!]!) { unstash(ids: $ids) }"


def _undo(fn, *gone):
    """A cleanup that runs ``fn`` and treats only the named not-found codes as already deleted."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _budget(ctx, cap_s):
    """A wait bound that never exceeds what the check has left, with a floor."""
    return max(10.0, min(cap_s, (ctx.time_left() or 300.0) - 60.0))


def _until(read, done, *, budget_s, label):
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{label}: not reached within {budget_s:.0f}s, last {value!r}")
        time.sleep(2.0)


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _post(url, headers, query, variables, verify):
    """Send one GraphQL request; return the decoded response body."""
    resp = requests.post(url, json={"query": query, "variables": variables}, headers=headers,
                         timeout=30, verify=verify)
    assert resp.status_code == 200, f"GraphQL POST answered HTTP {resp.status_code}: {resp.text!r}"
    return resp.json()


def _propagating(body):
    """True while AppSync cannot yet assume, or DynamoDB not yet honour, the new data source role."""
    for err in body.get("errors") or []:
        if err.get("errorType") == "Unauthorized" and (err.get("message") or "").startswith(
                "Unable to assume role"):
            return True
        if err.get("errorType") in ("DynamoDB:UnrecognizedClientException",
                                    "DynamoDB:AccessDeniedException"):
            return True
    return False


def _send(ctx, url, headers, query, variables):
    """POST, re-sending (at most 10 times) only while the new role is still propagating."""
    end = time.monotonic() + _budget(ctx, 120.0)
    for attempt in range(10):
        body = _post(url, headers, query, variables, ctx.http_verify)
        if not _propagating(body) or time.monotonic() > end:
            return body
        time.sleep(min(2.0 * 2 ** attempt, 10.0))
    return body


def _stored(ddb, table, pk):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


def _table(ctx, ddb, prefix, label):
    name = ctx.unique_name(prefix)
    arn = ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST", Tags=label,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_undo(lambda n=name: ddb.delete_table(TableName=n), "ResourceNotFoundException"))
    return name, arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A BatchPutItem resolver returns every full item it wrote, per table in request order,
    while BatchDeleteItem over the same items returns only their keys; DynamoDB agrees with both.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-batch-put-item.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-batch-delete-item.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")
    label = [{"Key": "sim2real", "Value": CHECK}]

    table_a, arn_a = _table(ctx, ddb, "sim2real-xsvc-bput-a-", label)
    table_b, arn_b = _table(ctx, ddb, "sim2real-xsvc-bput-b-", label)
    for name in (table_a, table_b):
        ddb.get_waiter("table_exists").wait(TableName=name,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-bput-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=label,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="batch-write", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:BatchWriteItem", "Resource": [arn_a, arn_b]}]}))

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-bput-"),
                                 authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    status = _until(lambda: gql.get_schema_creation_status(apiId=api_id)["status"],
                    lambda s: s in ("SUCCESS", "FAILED"), budget_s=_budget(ctx, 120.0),
                    label="schema creation")
    assert status == "SUCCESS", f"schema creation ended {status!r}"

    gql.create_data_source(apiId=api_id, name="tables", type="AMAZON_DYNAMODB",
                           serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": table_a, "awsRegion": ctx.region})
    for field, code in (("stash", STASH), ("unstash", UNSTASH)):
        gql.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field,
                            dataSourceName="tables",
                            code=code.replace("@@A@@", table_a).replace("@@B@@", table_b),
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    url, route = ctx.endpoint_route(api["uris"]["GRAPHQL"])
    headers = {"x-api-key": key, **route}

    # Request order is deliberately not key order, so a sorted echo is caught.
    ids = ["row-c", "row-a", "row-b"]
    body = _send(ctx, url, headers, STASH_Q, {"ids": ids, "note": "kept"})
    assert not body.get("errors"), f"the BatchPutItem mutation failed: {body!r}"
    put = json.loads(body["data"]["stash"])
    assert sorted(put) == sorted([table_a, table_b]), f"BatchPutItem data keys: {sorted(put)!r}"
    want_a = [{"pk": pk, "note": "kept", "rank": i + 1} for i, pk in enumerate(ids)]
    want_b = [{"pk": pk, "flags": ["x", "y"]} for pk in ids]
    assert put[table_a] == want_a, f"first table's echo {put[table_a]!r}, expected {want_a!r}"
    assert put[table_b] == want_b, f"second table's echo {put[table_b]!r}, expected {want_b!r}"

    for i, pk in enumerate(ids):
        got_a = _stored(ddb, table_a, pk)
        assert got_a == {"pk": {"S": pk}, "note": {"S": "kept"}, "rank": {"N": str(i + 1)}}, (
            f"DynamoDB holds {got_a!r} for the first table's {pk!r}")
        got_b = _stored(ddb, table_b, pk)
        assert got_b == {"pk": {"S": pk}, "flags": {"L": [{"S": "x"}, {"S": "y"}]}}, (
            f"DynamoDB holds {got_b!r} for the second table's {pk!r}")

    body = _send(ctx, url, headers, UNSTASH_Q, {"ids": ids})
    assert not body.get("errors"), f"the BatchDeleteItem mutation failed: {body!r}"
    removed = json.loads(body["data"]["unstash"])
    keys_only = [{"pk": pk} for pk in ids]
    assert removed == {table_a: keys_only, table_b: keys_only}, (
        f"BatchDeleteItem must echo only the keys in request order, got {removed!r}")
    left = [(t, pk) for t in (table_a, table_b) for pk in ids if _stored(ddb, t, pk) is not None]
    assert left == [], f"items still stored after the batch delete: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

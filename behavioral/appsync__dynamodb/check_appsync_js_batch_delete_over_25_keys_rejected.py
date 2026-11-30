"""appsync-js-batch-delete-over-25-keys-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-batch-delete-over-25-keys-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb", "iam"]

SCHEMA = """schema { query: Query mutation: Mutation }
type Query { ping: String }
type Mutation { removeMany(ids: [ID!]!): [ID] }
"""

# The batch names its table in the request itself; @@TABLE@@ is replaced with the check's table.
RESOLVER = """import { util } from '@aws-appsync/utils';
import * as ddb from '@aws-appsync/utils/dynamodb';

export function request(ctx) {
  const keys = ctx.args.ids.map((id) => ({ pk: id }));
  return ddb.batchDelete({ tables: { '@@TABLE@@': keys } });
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.data['@@TABLE@@'].map((k) => (k ? k.pk : null));
}
"""

MUTATION = "mutation M($ids: [ID!]!) { removeMany(ids: $ids) }"
KEY_LIMIT = 25


def _drop(fn, *gone_codes):
    """Run a delete; only the resource's own not-found codes count as already gone."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _wait(read, ok, *, budget_s, what, every_s=2.0):
    """Read until ``ok(value)``; raise naming the last value when the budget runs out."""
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(every_s)


def _graphql(url, headers, variables, verify):
    """POST the mutation; return (HTTP status, decoded JSON body)."""
    resp = requests.post(url, json={"query": MUTATION, "variables": variables},
                         headers=headers, timeout=30, verify=verify)
    return resp.status_code, (resp.json() if resp.content else {})


# While a new role propagates, AppSync's assumed credentials can be refused by DynamoDB.
_STALE_ROLE = "The security token included in the request is invalid."


def _settled(url, headers, variables, verify):
    """POST the mutation, re-sending it (bounded) only while the role is still propagating."""
    for attempt in range(10):
        status, body = _graphql(url, headers, variables, verify)
        if not any((e.get("message") or "").startswith(_STALE_ROLE)
                   for e in body.get("errors") or []):
            return status, body
        time.sleep(min(1.0 * 2 ** attempt, 8.0))
    raise AssertionError(f"the data source role was still refused after 10 attempts: {body!r}")


def _message_parts(message):
    """Split a DynamoDB validation message into its fixed parts, dropping the echoed request value
    and the request id, which differ on every call."""
    lead, _, rest = message.partition("Value '")
    _, _, rest = rest.partition("' at '")
    clause, _, rest = rest.partition(" (Service: ")
    service, _, _ = rest.partition(", Request ID: ")
    return lead, clause, service


def _remove_role(iam, name):
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _present(ddb, table, ids):
    """The subset of ``ids`` whose items a strongly consistent BatchGetItem returns."""
    found: set[str] = set()
    pending = {table: {"Keys": [{"pk": {"S": i}} for i in ids], "ConsistentRead": True}}
    for _ in range(8):
        out = ddb.batch_get_item(RequestItems=pending)
        found |= {it["pk"]["S"] for it in out["Responses"].get(table, [])}
        pending = out.get("UnprocessedKeys") or {}
        if not pending:
            return found
        time.sleep(1.0)
    raise AssertionError(f"BatchGetItem still had unprocessed keys after 8 rounds: {pending!r}")


def _seed(ddb, table, ids):
    for start in range(0, len(ids), KEY_LIMIT):
        chunk = ids[start:start + KEY_LIMIT]
        pending = {table: [{"PutRequest": {"Item": {"pk": {"S": i}, "note": {"S": "seed"}}}}
                           for i in chunk]}
        for _ in range(8):
            pending = ddb.batch_write_item(RequestItems=pending).get("UnprocessedItems") or {}
            if not pending:
                break
            time.sleep(1.0)
        assert not pending, f"seeding left unprocessed writes: {pending!r}"


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JS resolver's ddb.batchDelete of 26 keys is refused and deletes nothing, while the same
    batch cut to the documented 25-key limit deletes exactly those 25 items.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/built-in-modules.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-batch-delete-item.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")
    label = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-bdel-")
    arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=label,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_drop(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-bdel-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=label,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="batch-delete", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:BatchWriteItem", "Resource": arn}]}))

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-bdel-"),
                                 authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_drop(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    state = _wait(lambda: gql.get_schema_creation_status(apiId=api_id)["status"],
                  lambda s: s in ("SUCCESS", "FAILED"), budget_s=120, what="schema creation")
    assert state == "SUCCESS", f"schema creation ended {state!r}"

    source = ctx.unique_name("bdel").replace("-", "_")
    gql.create_data_source(apiId=api_id, name=source, type="AMAZON_DYNAMODB",
                           serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    gql.create_resolver(apiId=api_id, typeName="Mutation", fieldName="removeMany",
                        dataSourceName=source, code=RESOLVER.replace("@@TABLE@@", table),
                        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    url, route = ctx.endpoint_route(api["uris"]["GRAPHQL"])
    headers = {"x-api-key": key, **route}

    ids = [f"item-{n:02d}" for n in range(KEY_LIMIT + 1)]
    _seed(ddb, table, ids)
    assert _present(ddb, table, ids) == set(ids), "the 26 seeded items are not all readable"

    # The role's grant reaches AppSync only after IAM propagates: a one-key batch on an absent
    # key deletes nothing and answers without errors once it has.
    clean = []

    def _warm():
        status, body = _graphql(url, headers, {"ids": ["absent-key"]}, ctx.http_verify)
        ok = status == 200 and not body.get("errors") and body["data"]["removeMany"] == ["absent-key"]
        clean.append(ok)
        return clean[-3:]

    _wait(_warm, lambda last: last == [True, True, True], budget_s=180, every_s=2.0,
          what="three consecutive clean answers once the data source role takes effect")

    status, body = _settled(url, headers, {"ids": ids}, ctx.http_verify)
    assert status == 200, f"a 26-key batch answered HTTP {status}: {body!r}"
    errors = body.get("errors") or []
    assert len(errors) == 1, f"a 26-key batch must carry exactly one error, got {body!r}"
    got = (errors[0].get("errorType"), *_message_parts(errors[0].get("message") or ""))
    want = (
        "DynamoDB:DynamoDbException",
        "1 validation error detected: ",
        "requestItems' failed to satisfy constraint: Map value must satisfy constraint: "
        f"[Member must have length less than or equal to {KEY_LIMIT}, "
        "Member must have length greater than or equal to 1]",
        "DynamoDb, Status Code: 400",
    )
    assert got == want, f"the 26-key refusal was {got!r}, expected {want!r}"
    assert body.get("data", {}).get("removeMany") is None, (
        f"the refused batch still returned data: {body.get('data')!r}")
    left = _present(ddb, table, ids)
    assert left == set(ids), f"the refused batch deleted {sorted(set(ids) - left)!r}"

    status, body = _settled(url, headers, {"ids": ids[:KEY_LIMIT]}, ctx.http_verify)
    assert status == 200 and not body.get("errors"), f"a 25-key batch failed: {status} {body!r}"
    assert body["data"]["removeMany"] == ids[:KEY_LIMIT], (
        f"the 25-key batch must echo its keys in request order, got {body['data']['removeMany']!r}")
    left = _present(ddb, table, ids)
    assert left == {ids[-1]}, f"after the 25-key batch the table holds {sorted(left)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""appsync-transact-get-item-without-table-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-transact-get-item-without-table-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """type Query { pair(a: ID!, b: ID!, bare: Boolean!): AWSJSON }
schema { query: Query }
"""

# With bare set, the second request item carries its key but no table.
CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const first = { table: ctx.env.TABLE, key: util.dynamodb.toMapValues({ pk: ctx.args.a }) };
  const second = { key: util.dynamodb.toMapValues({ pk: ctx.args.b }) };
  if (!ctx.args.bare) {
    second.table = ctx.env.TABLE;
  }
  return { operation: 'TransactGetItems', transactItems: [first, second] };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.items;
}
"""

GQL = "query Q($a: ID!, $b: ID!, $bare: Boolean!) { pair(a: $a, b: $b, bare: $bare) }"

_PROPAGATING = ("Unable to assume role", "The security token included in the request is invalid",
                "is not authorized to perform")


def _gone_ok(undo, *codes):
    """A teardown that tolerates only the resource's own not-found codes."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _drop_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _until(ctx, read, done, what):
    """Re-read every 2 s until ``done(value)``, within the check's remaining time."""
    limit = time.monotonic() + max(20.0, min(180.0, (ctx.time_left() or 300.0) - 60.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > limit:
            raise AssertionError(f"{what} never happened; last read {value!r}")
        time.sleep(2.0)


def _call(ctx, url, key, bare):
    """Send the query, repeating it (at most 10 times) only while the role still propagates."""
    variables = {"a": "alpha", "b": "beta", "bare": bare}
    for attempt in range(10):
        resp = requests.post(url, json={"query": GQL, "variables": variables},
                             headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify)
        body = resp.json()
        texts = [e.get("message") or "" for e in body.get("errors") or []]
        if not any(p in t for t in texts for p in _PROPAGATING):
            return resp.status_code, body
        if (ctx.time_left() or 300.0) < 30:
            break
        time.sleep(min(2.0 * 2 ** attempt, 10.0))
    raise AssertionError(f"the data source role never took effect: {body!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A TransactGetItems request item must name its table: one item without it fails the
    whole read with no items, and the same request naming the table reads both items.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-get-items.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-tgnot-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=marker,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_gone_ok(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    ddb.put_item(TableName=table, Item={"pk": {"S": "alpha"}, "weight": {"N": "3"}})
    ddb.put_item(TableName=table, Item={"pk": {"S": "beta"}, "weight": {"N": "8"}})

    role = ctx.unique_name("sim2real-xsvc-tgnot-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=marker)["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-own-table", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn}],
    }))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-tgnot-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    status = _until(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                    lambda s: s in ("SUCCESS", "FAILED", "NOT_APPLICABLE"), "schema creation")
    assert status == "SUCCESS", f"the schema ended {status!r}, expected 'SUCCESS'"
    appsync.put_graphql_api_environment_variables(apiId=api_id, environmentVariables={"TABLE": table})

    appsync.create_data_source(apiId=api_id, name="weights", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="pair",
                            dataSourceName="weights", code=CODE,
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    both = [{"pk": "alpha", "weight": 3}, {"pk": "beta", "weight": 8}]

    status, body = _call(ctx, url, key, False)
    assert status == 200 and not body.get("errors"), f"the two-item read failed: {status} {body!r}"
    items = json.loads(body["data"]["pair"])
    assert items == both, f"the two-item read returned {items!r}, expected {both!r}"

    status, body = _call(ctx, url, key, True)
    assert status == 200, f"the read missing a table answered HTTP {status}: {body!r}"
    errors = body.get("errors") or []
    assert len(errors) == 1, f"the read missing a table must carry one error, got {body!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    want = ("Code", "TransactGetItem requires a DynamoDB table to be provided.")
    assert got == want, f"the read missing a table was refused as {got!r}, expected {want!r}"
    assert (body.get("data") or {}).get("pair") is None, (
        f"the refused read still answered data {body.get('data')!r}")

    status, body = _call(ctx, url, key, False)
    assert status == 200 and not body.get("errors"), (
        f"naming the table again did not restore the read: {status} {body!r}")
    items = json.loads(body["data"]["pair"])
    assert items == both, f"the restored read returned {items!r}, expected {both!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""appsync-batch-put-result-data-keyed-by-each-table-name."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-batch-put-result-data-keyed-by-each-table-name"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """type Query { noop: String }
type Mutation { stock(shelf: [ID!]!, crate: [ID!]!): AWSJSON }
schema { query: Query mutation: Mutation }
"""

# One BatchPutItem writes the shelf ids to SHELF and the crate ids to CRATE.
CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const tables = {};
  tables[ctx.env.SHELF] = ctx.args.shelf.map((pk) => util.dynamodb.toMapValues({ pk, bin: 'shelf' }));
  tables[ctx.env.CRATE] = ctx.args.crate.map((pk) => util.dynamodb.toMapValues({ pk, bin: 'crate' }));
  return { operation: 'BatchPutItem', tables };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return { data: ctx.result.data, unprocessed: ctx.result.unprocessedItems };
}
"""

GQL = "mutation S($s: [ID!]!, $c: [ID!]!) { stock(shelf: $s, crate: $c) }"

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


def _call(ctx, url, key, shelf, crate):
    """Send the mutation, repeating it (at most 10 times) only while the role still propagates."""
    for attempt in range(10):
        resp = requests.post(url, json={"query": GQL, "variables": {"s": shelf, "c": crate}},
                             headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify)
        body = resp.json()
        texts = [e.get("message") or "" for e in body.get("errors") or []]
        if not any(p in t for t in texts for p in _PROPAGATING):
            return resp.status_code, body
        if (ctx.time_left() or 300.0) < 30:
            break
        time.sleep(min(2.0 * 2 ** attempt, 10.0))
    raise AssertionError(f"the data source role never took effect: {body!r}")


def _new_table(ctx, ddb, prefix, marker):
    name = ctx.unique_name(prefix)
    arn = ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST", Tags=marker,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_gone_ok(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    return name, arn


def _read(ddb, table, pk):
    item = ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")
    return None if item is None else {k: v["S"] for k, v in item.items()}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A BatchPutItem across two tables exposes ctx.result.data keyed by each table's name, each
    list holding that table's written items in request order, and each item lands in its own table.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-batch-put-item.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    shelf, shelf_arn = _new_table(ctx, ddb, "sim2real-xsvc-bput-shelf-", marker)
    crate, crate_arn = _new_table(ctx, ddb, "sim2real-xsvc-bput-crate-", marker)
    for name in (shelf, crate):
        ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-bput-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=marker)["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="write-both-tables", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:BatchWriteItem",
                       "Resource": [shelf_arn, crate_arn]}],
    }))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-bput-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    status = _until(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                    lambda s: s in ("SUCCESS", "FAILED", "NOT_APPLICABLE"), "schema creation")
    assert status == "SUCCESS", f"the schema ended {status!r}, expected 'SUCCESS'"
    appsync.put_graphql_api_environment_variables(
        apiId=api_id, environmentVariables={"SHELF": shelf, "CRATE": crate})

    appsync.create_data_source(apiId=api_id, name="stockroom", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": shelf, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="stock",
                            dataSourceName="stockroom", code=CODE,
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    shelf_ids, crate_ids = ["s-3", "s-1", "s-2"], ["c-9"]
    status, body = _call(ctx, url, key, shelf_ids, crate_ids)
    assert status == 200 and not body.get("errors"), f"the two-table batch failed: {status} {body!r}"
    result = json.loads(body["data"]["stock"])
    data = result["data"]
    assert sorted(data) == sorted([shelf, crate]), (
        f"ctx.result.data is keyed by {len(data)} name(s) {sorted(data)!r}, expected the two table names")
    want_shelf = [{"pk": pk, "bin": "shelf"} for pk in shelf_ids]
    assert data[shelf] == want_shelf, f"the shelf table's list was {data[shelf]!r}, expected {want_shelf!r}"
    want_crate = [{"pk": pk, "bin": "crate"} for pk in crate_ids]
    assert data[crate] == want_crate, f"the crate table's list was {data[crate]!r}, expected {want_crate!r}"
    assert result["unprocessed"] == {shelf: [], crate: []}, (
        f"a fully written batch reported unprocessed items {result['unprocessed']!r}")

    for pk in shelf_ids:
        assert _read(ddb, shelf, pk) == {"pk": pk, "bin": "shelf"}, f"{pk!r} is not in the shelf table"
        assert _read(ddb, crate, pk) is None, f"{pk!r} was also written to the crate table"
    for pk in crate_ids:
        assert _read(ddb, crate, pk) == {"pk": pk, "bin": "crate"}, f"{pk!r} is not in the crate table"
        assert _read(ddb, shelf, pk) is None, f"{pk!r} was also written to the shelf table"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

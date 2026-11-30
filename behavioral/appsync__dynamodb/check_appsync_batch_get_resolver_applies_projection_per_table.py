"""appsync-batch-get-resolver-applies-projection-per-table."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-batch-get-resolver-applies-projection-per-table"
GROUP = "batch-operations"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query {
  catalogue(skus: [String!]!, warehouse: String!): AWSJSON
}
schema { query: Query }
"""

#: Products are read through a projection; the stock table has none and returns whole items.
RESOLVER = """import * as ddb from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  const tables = {};
  tables[%(products)s] = {
    keys: ctx.args.skus.map((sku) => ({ sku })),
    projection: ['sku', 'title'],
    consistentRead: true,
  };
  tables[%(stock)s] = { keys: [{ sku: ctx.args.warehouse }], consistentRead: true };
  return ddb.batchGet({ tables });
}
export function response(ctx) {
  const failure = ctx.error ? { type: ctx.error.type, message: ctx.error.message } : null;
  return { outcome: ctx.result === undefined ? null : ctx.result, failure };
}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _keyed_table(ctx, ddb, prefix: str) -> str:
    """An on-demand table keyed by the string attribute ``sku``."""
    name = ctx.unique_name(prefix)
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    return name


def _graphql(ctx, url: str, document: str, variables: dict) -> dict:
    """POST a SigV4-signed GraphQL document to the API's published endpoint; return the body."""
    target, extra = ctx.endpoint_route(url)
    body = json.dumps({"query": document, "variables": variables})
    creds = ctx.client("appsync")._request_signer._credentials.get_frozen_credentials()
    signed = AWSRequest(method="POST", url=target, data=body,
                        headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(signed)
    resp = requests.post(target, data=body, headers={**dict(signed.headers), **extra},
                         verify=ctx.http_verify, timeout=30)
    assert resp.status_code == 200, f"GraphQL POST answered HTTP {resp.status_code}: {resp.text[:400]!r}"
    return resp.json()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A batchGet resolver returns, per table, one slot per requested key in request order, a null
    slot for a missing key, and only the attributes that table's projection names.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-batch-get-item.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    asy = ctx.client("appsync")

    products = _keyed_table(ctx, ddb, "sim2real-xsvc-bget-prod-")
    stock = _keyed_table(ctx, ddb, "sim2real-xsvc-bget-stock-")
    for name in (products, stock):
        ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-bget-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "appsync.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def remove_role() -> None:
        try:
            iam.delete_role_policy(RoleName=role, PolicyName="batch-read")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_teardown(remove_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="batch-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:BatchGetItem"],
            "Resource": [f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{t}"
                         for t in (products, stock)],
        }],
    }))

    api = asy.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-bget-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: asy.delete_graphql_api(apiId=api_id), "NotFoundException"))
    asy.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + min(120.0, ctx.time_left() or 120.0)
    while True:
        status = asy.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"
    asy.create_data_source(
        apiId=api_id, name="shop", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": products, "awsRegion": ctx.region},
    )
    asy.create_resolver(
        apiId=api_id, typeName="Query", fieldName="catalogue", kind="UNIT", dataSourceName="shop",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=RESOLVER % {"products": json.dumps(products), "stock": json.dumps(stock)},
    )

    for sku, title, price in (("lamp-02", "Desk lamp", "39"), ("mug-11", "Glazed mug", "12")):
        ddb.put_item(TableName=products, Item={
            "sku": {"S": sku}, "title": {"S": title}, "price": {"N": price},
        })
    ddb.put_item(TableName=stock, Item={
        "sku": {"S": "depot-north"}, "onHand": {"N": "140"}, "aisle": {"S": "C4"},
    })

    document = "query Q($s: [String!]!, $w: String!) { catalogue(skus: $s, warehouse: $w) }"
    variables = {"s": ["mug-11", "sofa-99", "lamp-02"], "w": "depot-north"}
    # The first read retries while AppSync cannot yet assume the new role.
    for attempt in range(8):
        reply = _graphql(ctx, api["uris"]["GRAPHQL"], document, variables)
        assert "errors" not in reply, f"the GraphQL response carried errors: {reply['errors']!r}"
        value = json.loads(reply["data"]["catalogue"])
        if value["failure"] is None:
            break
        time.sleep(min(2 ** attempt, 10))
    assert value["failure"] is None, f"the batchGet resolver kept failing: {value['failure']!r}"
    got = value["outcome"]

    assert set(got["data"]) == {products, stock}, (
        f"the result is keyed by {len(got['data'])} table name(s), not exactly the two requested"
    )
    assert got["data"][products] == [
        {"sku": "mug-11", "title": "Glazed mug"},
        None,
        {"sku": "lamp-02", "title": "Desk lamp"},
    ], f"the projected product slots came back as {got['data'][products]!r}"
    assert got["data"][stock] == [{"sku": "depot-north", "onHand": 140, "aisle": "C4"}], (
        f"the unprojected stock slot came back as {got['data'][stock]!r}"
    )
    assert got["unprocessedKeys"] == {products: [], stock: []}, (
        f"a fully served batch reported unprocessed keys {list(got['unprocessedKeys'].values())!r}"
    )

    stored = ddb.get_item(TableName=products, Key={"sku": {"S": "lamp-02"}}, ConsistentRead=True)["Item"]
    assert stored["price"] == {"N": "39"}, f"the attribute the projection left out reads {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

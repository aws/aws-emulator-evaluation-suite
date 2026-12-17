"""appsync-vtl-transact-get-absent-key-returns-empty-object-at-its-position."""
from __future__ import annotations

import json
import time
from typing import Any

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-transact-get-absent-key-returns-empty-object-at-its-position"
GROUP = "resolver-data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query {
  lookup(skus: [String!]!): AWSJSON
}
schema { query: Query }
"""

# One request item per argument, in argument order, against the one table.
LOOKUP_REQUEST = """{
  "version": "2018-05-29",
  "operation": "TransactGetItems",
  "transactItems": [
  #foreach($sku in $ctx.args.skus)
    { "table": "%s", "key": { "sku": $util.dynamodb.toDynamoDBJson($sku) } }#if($foreach.hasNext),#end
  #end
  ]
}"""

LOOKUP_RESPONSE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result.items)"""


def _guarded(undo, *missing: str):
    """A cleanup that treats the listed not-found codes as already deleted and raises the rest."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _drop_role(iam, name: str, policy: str) -> None:
    _guarded(lambda: iam.delete_role_policy(RoleName=name, PolicyName=policy), "NoSuchEntity")()
    iam.delete_role(RoleName=name)


def _post(ctx, url: str, key: str, skus: list) -> dict:
    """POST one lookup query with the API key; the decoded GraphQL body."""
    doc = {"query": "query($s: [String!]!) { lookup(skus: $s) }", "variables": {"s": skus}}
    resp = requests.post(ctx.endpoint_url(url), json=doc, headers={"x-api-key": key},
                         verify=ctx.http_verify, timeout=30)
    assert resp.status_code == 200, f"GraphQL POST answered {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _role_not_ready(body: dict) -> bool:
    """True when AppSync could not yet assume the data source role, which IAM propagation explains."""
    return any(e.get("errorType") == "Unauthorized"
               and (e.get("message") or "").startswith("Unable to assume role")
               for e in body.get("errors") or [])


def _query(ctx, *args) -> dict:
    """``_post`` retried, a bounded number of times, only while the new role is not yet assumable."""
    body: dict = {}
    for attempt in range(8):
        body = _post(ctx, *args)
        if not _role_not_ready(body):
            return body
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"AppSync still could not assume the data source role: {body!r}")

def _lookup(ctx, url: str, key: str, skus: list) -> list:
    """The decoded item list of a lookup that must succeed."""
    body = _query(ctx, url, key, skus)
    assert not body.get("errors"), f"lookup {skus!r} failed: {body!r}"
    return json.loads(body["data"]["lookup"])


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "plane:data", "dp:endpoint")
def run(ctx: Any) -> None:
    """A VTL TransactGetItems resolver answers a key with no item with an empty object in its slot,
    not an error; the slot follows request order and fills once DynamoDB holds the item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transact-get-items.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-tgnull-")
    role = ctx.unique_name("sim2real-xsvc-tgnull-")[:64]
    policy = "read-stock"

    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_guarded(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    ddb.put_item(TableName=table, Item={"sku": {"S": "bolt-m4"}, "qty": {"N": "40"}})
    ddb.put_item(TableName=table, Item={"sku": {"S": "nut-m4"}, "qty": {"N": "75"}})

    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                     "Principal": {"Service": "appsync.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: _drop_role(iam, role, policy), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-tgnull-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_guarded(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + 90
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)["status"]
        if status in ("SUCCESS", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == "SUCCESS", f"schema creation ended {status!r}, expected 'SUCCESS'"
    appsync.create_data_source(apiId=api_id, name="stock", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="lookup", dataSourceName="stock",
                            kind="UNIT", requestMappingTemplate=LOOKUP_REQUEST % table,
                            responseMappingTemplate=LOOKUP_RESPONSE)
    url = api["uris"]["GRAPHQL"]

    bolt = {"sku": "bolt-m4", "qty": 40}
    nut = {"sku": "nut-m4", "qty": 75}
    asked = ["bolt-m4", "washer-m4", "nut-m4"]
    first = _query(ctx, url, key, asked)
    assert not first.get("errors"), f"the lookup failed: {first!r}"
    items = json.loads(first["data"]["lookup"])
    assert items == [bolt, {}, nut], f"lookup {asked!r} returned {items!r}, expected [bolt, {{}}, nut]"

    reordered = _lookup(ctx, url, key, ["washer-m4", "nut-m4", "bolt-m4"])
    assert reordered == [{}, nut, bolt], f"the reordered lookup returned {reordered!r}"

    ddb.put_item(TableName=table, Item={"sku": {"S": "washer-m4"}, "qty": {"N": "9"}})
    stored = ddb.get_item(TableName=table, Key={"sku": {"S": "washer-m4"}}, ConsistentRead=True).get("Item")
    assert stored == {"sku": {"S": "washer-m4"}, "qty": {"N": "9"}}, f"DynamoDB holds {stored!r}"
    washer = {"sku": "washer-m4", "qty": 9}
    filled = _lookup(ctx, url, key, asked)
    assert filled == [bolt, washer, nut], f"after the write the lookup returned {filled!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

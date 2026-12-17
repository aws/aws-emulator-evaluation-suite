"""appsync-vtl-transact-get-without-transact-items-rejected."""
from __future__ import annotations

import json
import time
from typing import Any

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-transact-get-without-transact-items-rejected"
GROUP = "resolver-request-validation"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query {
  listed(ids: [String!]!): AWSJSON
  emptied(ids: [String!]!): AWSJSON
  omitted(ids: [String!]!): AWSJSON
}
schema { query: Query }
"""

ITEMS_FROM_ARGS = """[
  #foreach($id in $ctx.args.ids)
    { "table": "%s", "key": { "id": $util.dynamodb.toDynamoDBJson($id) } }#if($foreach.hasNext),#end
  #end
  ]"""

# The three request templates differ only in what they send as transactItems.
TEMPLATES = {
    "listed": '{\n  "version": "2018-05-29",\n  "operation": "TransactGetItems",\n'
              '  "transactItems": ' + ITEMS_FROM_ARGS + "\n}",
    "emptied": '{\n  "version": "2018-05-29",\n  "operation": "TransactGetItems",\n'
               '  "transactItems": []\n}',
    "omitted": '{\n  "version": "2018-05-29",\n  "operation": "TransactGetItems"\n}',
}

RESPONSE = """#if($ctx.error)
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


def _post(ctx, url: str, key: str, field: str, ids: list) -> dict:
    """POST one query of ``field`` with the API key; the decoded GraphQL body."""
    doc = {"query": "query($i: [String!]!) { %s(ids: $i) }" % field, "variables": {"i": ids}}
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

def _only_error(body: dict, field: str) -> tuple:
    """``(errorType, message, path)`` of the single error of a field that resolved to null."""
    assert body.get("data") == {field: None}, f"{field} returned data {body.get('data')!r}, expected null"
    errors = body.get("errors") or []
    assert len(errors) == 1, f"{field} carried {len(errors)} errors, expected one: {errors!r}"
    return errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:endpoint")
def run(ctx: Any) -> None:
    """A VTL TransactGetItems template whose transactItems is empty, or absent, is refused with no
    data, while the same template listing the keys reads every item in request order.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transact-get-items.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-tgnone-")
    role = ctx.unique_name("sim2real-xsvc-tgnone-")[:64]
    policy = "read-badges"

    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_guarded(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    ddb.put_item(TableName=table, Item={"id": {"S": "badge-7"}, "holder": {"S": "Mateo"}})
    ddb.put_item(TableName=table, Item={"id": {"S": "badge-3"}, "holder": {"S": "Ana"}})

    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                     "Principal": {"Service": "appsync.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: _drop_role(iam, role, policy), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-tgnone-"),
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
    appsync.create_data_source(apiId=api_id, name="badges", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, template in TEMPLATES.items():
        request = template % table if "%s" in template else template
        appsync.create_resolver(apiId=api_id, typeName="Query", fieldName=field, dataSourceName="badges",
                                kind="UNIT", requestMappingTemplate=request, responseMappingTemplate=RESPONSE)
    url = api["uris"]["GRAPHQL"]

    ids = ["badge-3", "badge-7"]
    listed = _query(ctx, url, key, "listed", ids)
    assert not listed.get("errors"), f"the listing template failed: {listed!r}"
    got_items = json.loads(listed["data"]["listed"])
    want_items = [{"id": "badge-3", "holder": "Ana"}, {"id": "badge-7", "holder": "Mateo"}]
    assert got_items == want_items, f"the listing template read {got_items!r}, expected {want_items!r}"

    emptied = _only_error(_query(ctx, url, key, "emptied", ids), "emptied")
    want = ("MappingTemplate", "TransactGetItems requires at least one transact get item to be provided.",
            ["emptied"])
    assert emptied == want, f"an empty transactItems was refused as {emptied!r}, expected {want!r}"

    omitted = _only_error(_query(ctx, url, key, "omitted", ids), "omitted")
    want = ("MappingTemplate", "TransactGetItems requires a transactItems to be provided.", ["omitted"])
    assert omitted == want, f"an absent transactItems was refused as {omitted!r}, expected {want!r}"

    after = _query(ctx, url, key, "listed", ids[::-1])
    assert not after.get("errors"), f"the listing template failed afterwards: {after!r}"
    again = json.loads(after["data"]["listed"])
    assert again == want_items[::-1], f"the listing template afterwards read {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

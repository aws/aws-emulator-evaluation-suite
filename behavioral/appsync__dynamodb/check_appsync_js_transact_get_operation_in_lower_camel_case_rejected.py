"""appsync-js-transact-get-operation-in-lower-camel-case-rejected."""
from __future__ import annotations

import json
import time
from typing import Any

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-transact-get-operation-in-lower-camel-case-rejected"
GROUP = "resolver-request-validation"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Query {
  exact(sku: ID!): String
  camel(sku: ID!): String
}
schema { query: Query }
"""


def _resolver_code(table: str, operation: str) -> str:
    """An APPSYNC_JS resolver reading one ``sku`` through a TransactGetItems request."""
    return """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: '%s',
    transactItems: [{ table: '%s', key: util.dynamodb.toMapValues({ sku: ctx.args.sku }) }],
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return JSON.stringify(ctx.result.items[0]);
}
""" % (operation, table)


def _teardown(undo, *gone: str):
    """Run ``undo()`` at cleanup; any error but the named not-found codes propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _remove_table(ddb, name: str) -> None:
    """Delete ``name`` and wait for it to be gone."""
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _remove_role(iam, name: str) -> None:
    """Delete the role's inline policy and then the role."""
    _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="get-stock"),
              "NoSuchEntity")()
    iam.delete_role(RoleName=name)


def _ask(ctx, url: str, api_key: str, field: str, sku: str) -> dict:
    """POST one query for ``field`` authorized by ``api_key``; return the JSON body."""
    target, headers = ctx.endpoint_route(url)
    doc = {"query": "query($s: ID!) { %s(sku: $s) }" % field, "variables": {"s": sku}}
    resp = requests.post(target, json=doc, timeout=30, verify=ctx.http_verify,
                         headers={"x-api-key": api_key, **headers})
    assert resp.status_code == 200, f"HTTP {resp.status_code} from GraphQL: {resp.text[:300]!r}"
    return resp.json()


def _schema_ready(appsync, api_id: str) -> str:
    """Poll schema creation to a terminal status within 90 s."""
    end = time.monotonic() + 90
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)["status"]
        if status in ("SUCCESS", "FAILED") or time.monotonic() > end:
            return status
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:endpoint")
def run(ctx: Any) -> None:
    """The TransactGetItems operation name is case-sensitive: 'transactGetItems' is refused as an
    unsupported operation with no item returned, while 'TransactGetItems' reads the stored item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-get-items.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-tgcase-")
    role = ctx.unique_name("sim2real-xsvc-tgcase-")[:64]

    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    ddb.put_item(TableName=table, Item={"sku": {"S": "lamp-7"}, "onHand": {"N": "12"}})

    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="get-stock", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": arn}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-tgcase-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})
    api_id = api["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    status = _schema_ready(appsync, api_id)
    assert status == "SUCCESS", f"schema creation ended as {status!r}"
    appsync.create_data_source(apiId=api_id, name="stock", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, operation in (("exact", "TransactGetItems"), ("camel", "transactGetItems")):
        appsync.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                                dataSourceName="stock", code=_resolver_code(table, operation),
                                runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    url = api["graphqlApi"]["uris"]["GRAPHQL"]

    exact: dict = {}
    for attempt in range(8):  # the new role can take a few seconds to become assumable
        exact = _ask(ctx, url, api_key, "exact", "lamp-7")
        if not exact.get("errors"):
            break
        time.sleep(min(2 ** attempt, 10))
    assert not exact.get("errors"), f"the TransactGetItems resolver never read the item: {exact!r}"
    assert json.loads(exact["data"]["exact"]) == {"sku": "lamp-7", "onHand": 12}, (
        f"'TransactGetItems' returned {exact['data']!r}")

    camel = _ask(ctx, url, api_key, "camel", "lamp-7")
    assert camel.get("data") == {"camel": None}, f"'transactGetItems' returned {camel.get('data')!r}"
    errs = camel.get("errors") or []
    assert len(errs) == 1, f"expected one error for 'transactGetItems', got {errs!r}"
    got = (errs[0].get("errorType"), errs[0].get("message"), errs[0].get("path"))
    want = ("Code", "Unsupported operation 'transactGetItems'.", ["camel"])
    assert got == want, f"'transactGetItems' was refused as {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

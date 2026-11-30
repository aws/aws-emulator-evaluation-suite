"""appsync-js-get-item-request-without-key-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-get-item-request-without-key-rejected"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_JS = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

_SCHEMA = """
type Shelf { sku: ID! title: String }
type Query { keyed(sku: ID!): Shelf keyless(sku: ID!): Shelf }
schema { query: Query }
"""

_RESPONSE = """
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

_KEYED = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'GetItem', key: util.dynamodb.toMapValues({ sku: ctx.args.sku }),
           consistentRead: true };
}
""" + _RESPONSE

# The same request as the keyed one with only the required key left out.
_KEYLESS = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'GetItem', consistentRead: true };
}
""" + _RESPONSE

_ASK_KEYED = "query Q($s: ID!) { keyed(sku: $s) { sku title } }"
_ASK_KEYLESS = "query Q($s: ID!) { keyless(sku: $s) { sku title } }"


def _gone(fn, *missing: str):
    """Cleanup that runs ``fn`` and raises on anything but the resource's not-found codes."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return undo


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _tls(verify):
    """An SSL context for ``ctx.http_verify``: a CA bundle path, verify, or not verify."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _graphql(ctx, url: str, key: str, query: str, variables: dict) -> dict:
    """POST one GraphQL document to the API's published endpoint and decode the reply."""
    target, headers = ctx.endpoint_route(url)
    req = urllib.request.Request(
        target, method="POST",
        data=json.dumps({"query": query, "variables": variables}).encode(),
        headers={"Content-Type": "application/json", "x-api-key": key, **headers},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            code, text = resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        code, text = exc.code, exc.read().decode()
    assert code == 200, f"GraphQL POST answered HTTP {code}: {text[:400]!r}"
    return json.loads(text)


def _propagating(error: dict) -> bool:
    """An answer meaning the data source role or its policy is not yet usable."""
    return error.get("errorType") == "Unauthorized" or (
        "is not authorized to perform" in (error.get("message") or ""))


def _once_role_works(ctx, url, key, query, variables) -> dict:
    """Repeat a read while AppSync cannot yet assume the new data source role."""
    for attempt in range(8):
        body = _graphql(ctx, url, key, query, variables)
        errs = body.get("errors") or []
        if not errs or not _propagating(errs[0]):
            return body
        time.sleep(min(2 ** attempt, 8, max(1.0, (ctx.time_left() or 300.0) - 30)))
    raise AssertionError(f"the data source role was never assumable: {body!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A DynamoDB GetItem request from a JS resolver must name the item's key: without one the
    field resolves to null with an error, while the same request with the key returns the item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-getitem.html
    """
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")
    appsync = ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-shelf-")
    role = ctx.unique_name("sim2real-xsvc-shelf-role-")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, role), "NoSuchEntity"))

    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_gone(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    iam.put_role_policy(RoleName=role, PolicyName="shelf-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:GetItem"], "Resource": table_arn}]}))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-shelf-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    deadline = time.monotonic() + max(30.0, min(120.0, (ctx.time_left() or 300.0) - 60))
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status["status"] == "SUCCESS", f"the schema did not build: {status!r}"

    appsync.create_data_source(apiId=api_id, name="shelf", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, code in (("keyed", _KEYED), ("keyless", _KEYLESS)):
        appsync.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                                dataSourceName="shelf", runtime=_JS, code=code)
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]["uris"]["GRAPHQL"]

    sku = "sku-1"
    ddb.put_item(TableName=table, Item={"sku": {"S": sku}, "title": {"S": "lamp"}})

    # Positive control: the legal neighbour, the same GetItem naming the key.
    found = _once_role_works(ctx, url, key, _ASK_KEYED, {"s": sku})
    assert found == {"data": {"keyed": {"sku": sku, "title": "lamp"}}}, (
        f"the keyed GetItem should return the stored item: {found!r}"
    )

    refused = _graphql(ctx, url, key, _ASK_KEYLESS, {"s": sku})
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error for the keyless GetItem: {refused!r}"
    assert refused.get("data") == {"keyless": None}, (
        f"a GetItem without a key must resolve to null, not an item: {refused!r}"
    )
    got = (errors[0].get("errorType"), errors[0].get("message"))
    assert got == ("Code", "GetItem requires a key to be provided."), (
        f"the keyless GetItem was refused with {got!r}"
    )
    assert errors[0].get("path") == ["keyless"], f"the error names another field: {errors[0]!r}"

    # The stored item is untouched and the keyed read still serves it after the refusal.
    stored = ddb.get_item(TableName=table, Key={"sku": {"S": sku}}, ConsistentRead=True)["Item"]
    assert stored == {"sku": {"S": sku}, "title": {"S": "lamp"}}, f"the item changed: {stored!r}"
    again = _graphql(ctx, url, key, _ASK_KEYED, {"s": sku})
    assert again == found, f"the keyed GetItem stopped serving after the refusal: {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

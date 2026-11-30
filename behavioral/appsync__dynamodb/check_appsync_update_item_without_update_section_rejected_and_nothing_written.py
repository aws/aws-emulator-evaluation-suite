"""appsync-update-item-without-update-section-rejected-and-nothing-written."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-update-item-without-update-section-rejected-and-nothing-written"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Row { id: ID! label: String }
type Query { row(id: ID!): Row }
type Mutation {
  relabel(id: ID!, label: String!): Row
  relabelNoUpdate(id: ID!, label: String!): Row
}
schema { query: Query mutation: Mutation }
"""

# The response handler surfaces a data source error, so a refused request reaches the caller.
WITH_UPDATE = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'UpdateItem',
    key: util.dynamodb.toMapValues({ id: ctx.args.id }),
    update: {
      expression: 'SET #l = :l',
      expressionNames: { '#l': 'label' },
      expressionValues: util.dynamodb.toMapValues({ ':l': ctx.args.label }),
    },
  };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

WITHOUT_UPDATE = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'UpdateItem', key: util.dynamodb.toMapValues({ id: ctx.args.id }) };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

NO_UPDATE_MSG = "UpdateItem requires an update expression to be provided."
NO_UPDATE_TYPE = "Code"


# DynamoDB answers these while a new data source role or its policy is still propagating.
_PROPAGATING = ("is not authorized to perform", "The security token included in the request is invalid")

def _gone_ok(undo, *codes):
    """Cleanup that treats only the listed not-found codes as already deleted."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _tls(verify):
    """An SSL context for ``ctx.http_verify``: a CA bundle path, verify, or not verify."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _post(ctx, url, key, query, variables):
    """One GraphQL POST with the API key; returns ``(http status, parsed body)``."""
    data = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "Content-Type": "application/json", "x-api-key": key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _settled(ctx, url, key, query, variables):
    """Send ``query`` until neither the new API key nor the data source role is still propagating."""
    budget = max(30.0, min(180.0, (ctx.time_left() or 300.0) - 120.0))
    deadline = time.monotonic() + budget
    pause = 1.0
    for _ in range(10):
        status, body = _post(ctx, url, key, query, variables)
        errors = body.get("errors") or []
        kinds = {e.get("errorType") for e in errors}
        unpropagated = any(any(s in str(e.get("message")) for s in _PROPAGATING) for e in errors)
        if (status != 401 and not unpropagated
                and "Unauthorized" not in kinds and "UnauthorizedException" not in kinds):
            return status, body
        if time.monotonic() + pause > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError(f"API key or data source role never became usable: {status} {body!r}")


def _item(ddb, table, row_id):
    return ddb.get_item(TableName=table, Key={"id": {"S": row_id}}, ConsistentRead=True).get("Item")


def _drop_table(ddb, table):
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _drop_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An UpdateItem request object with no update section is refused at the caller and writes
    nothing to the table, while the same request carrying an update expression is applied.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-updateitem.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-noupd-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=marker,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-noupd-")
    role_arn = iam.create_role(
        RoleName=role, Tags=marker,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="rows", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:UpdateItem"], "Resource": table_arn}]}))

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-noupd-"),
                                 authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = gql.create_api_key(apiId=api_id, expires=int(time.time()) + 3 * 86400)["apiKey"]["id"]

    gql.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + 120
    while True:
        state = gql.get_schema_creation_status(apiId=api_id)["status"]
        if state in ("SUCCESS", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert state == "SUCCESS", f"schema creation ended in {state!r}"

    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    gql.create_data_source(apiId=api_id, name="rows", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    js = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
    for field, code in (("relabel", WITH_UPDATE), ("relabelNoUpdate", WITHOUT_UPDATE)):
        gql.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field, kind="UNIT",
                            dataSourceName="rows", runtime=js, code=code)
    url, _ = ctx.endpoint_route(api["uris"]["GRAPHQL"])

    seeded = ctx.unique_name("seeded-")
    absent = ctx.unique_name("absent-")
    ddb.put_item(TableName=table, Item={"id": {"S": seeded}, "label": {"S": "original"}})

    # Positive control: the same key and handler shape with an update section is applied.
    good = "mutation M($id: ID!, $l: String!) { relabel(id: $id, label: $l) { id label } }"
    status, body = _settled(ctx, url, key, good, {"id": seeded, "l": "first"})
    assert status == 200 and not body.get("errors"), f"control update answered {status}: {body!r}"
    assert body["data"]["relabel"] == {"id": seeded, "label": "first"}, f"control returned {body!r}"
    assert _item(ddb, table, seeded) == {"id": {"S": seeded}, "label": {"S": "first"}}, (
        f"control update not stored: {_item(ddb, table, seeded)!r}")

    bare = "mutation M($id: ID!, $l: String!) { relabelNoUpdate(id: $id, label: $l) { id label } }"
    for target in (seeded, absent):
        status, body = _settled(ctx, url, key, bare, {"id": target, "l": "second"})
        errors = body.get("errors") or []
        assert status == 200 and len(errors) == 1, f"UpdateItem without update gave {status}: {body!r}"
        assert (body.get("data") or {}).get("relabelNoUpdate") is None, (
            f"refused update still returned data: {body!r}")
        got = (errors[0].get("errorType"), errors[0].get("message"))
        assert got == (NO_UPDATE_TYPE, NO_UPDATE_MSG), f"refusal for key {target[:6]}... was {got!r}"

    assert _item(ddb, table, seeded) == {"id": {"S": seeded}, "label": {"S": "first"}}, (
        f"refused update changed the stored item: {_item(ddb, table, seeded)!r}")
    assert _item(ddb, table, absent) is None, (
        f"refused update created an item: {_item(ddb, table, absent)!r}")

    # Restore the update section on the key the refusal left absent: the write now lands.
    status, body = _settled(ctx, url, key, good, {"id": absent, "l": "second"})
    assert status == 200 and not body.get("errors"), f"restored update answered {status}: {body!r}"
    assert _item(ddb, table, absent) == {"id": {"S": absent}, "label": {"S": "second"}}, (
        f"restored update not stored: {_item(ddb, table, absent)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

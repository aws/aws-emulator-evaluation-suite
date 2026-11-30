"""js-resolver-decrement-of-absent-attribute-rejected-item-unchanged."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-resolver-decrement-of-absent-attribute-rejected-item-unchanged"
GROUP = "negative-classes"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Stock { id: ID! onHand: Int reserved: Int label: String }
type Query { stock(id: ID!): Stock }
type Mutation {
  takeOnHand(id: ID!, by: Int!): Stock
  takeReserved(id: ID!, by: Int!): Stock
}
schema { query: Query mutation: Mutation }
"""

READ_CODE = """
import { get } from '@aws-appsync/utils/dynamodb';
export function request(ctx) { return get({ key: { id: ctx.args.id }, consistentRead: true }); }
export function response(ctx) { return ctx.result; }
"""


def _take_code(attribute):
    """A resolver that decrements ``attribute`` and surfaces the data source's error as its own."""
    return """
import { update, operations } from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  return update({ key: { id: ctx.args.id }, update: { %s: operations.decrement(ctx.args.by) } });
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
""" % attribute


MISSING_OPERAND = "The provided expression refers to an attribute that does not exist in the item"


def _without_request_suffix(message):
    """The DynamoDB message AppSync relays, less its per-request ``(Service: ... Request ID: ...)`` tail."""
    return re.sub(r" \(Service: .*$", "", message, flags=re.S)


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _until(probe, ok, budget_s, what):
    """Read ``probe`` until ``ok`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last saw {value!r}")
        time.sleep(2)


def _gql(ctx, url, document, variables):
    """POST a SigV4-signed GraphQL document; ``(status, body)`` with HTTP errors as results."""
    creds = ctx.client("appsync")._request_signer._credentials.get_frozen_credentials()
    payload = json.dumps({"query": document, "variables": variables})
    req = AWSRequest(method="POST", url=url, data=payload,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(req)
    http = urllib.request.Request(url, data=payload.encode(), method="POST",
                                  headers=dict(req.headers.items()))
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(http, timeout=30, context=tls) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _resolve(ctx, url, document, variables):
    """``_gql`` retried, at most 10 times, while AppSync cannot yet assume the new data source role.

    A refused role assumption reaches no table, so the retry cannot apply an update twice.
    """
    delay = 1.0
    for _ in range(10):
        status, body = _gql(ctx, url, document, variables)
        errors = body.get("errors") or []
        if not any(e.get("errorType") == "Unauthorized"
                   and str(e.get("message", "")).startswith("Unable to assume role")
                   for e in errors):
            return status, body
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"AppSync could not assume the data source role after 10 tries: {body!r}")


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _drop_table(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _stand_up(ctx, *, prefix, schema, sources, resolvers, actions):
    """Tables, one AppSync role over them, an AWS_IAM GraphQL API, its data sources and resolvers.

    ``sources`` maps a data source name to its table; returns ``{source: (table, arn)}`` and the
    published GraphQL URL. Every create registers its delete before the next create.
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql_api = ctx.client("appsync")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    tables = {}
    for source in sources:
        name = ctx.unique_name(f"sim2real-xsvc-{prefix}-")
        arn = ddb.create_table(
            TableName=name, BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            Tags=tag_list,
        )["TableDescription"]["TableArn"]
        ctx.on_cleanup(_teardown(lambda n=name: _drop_table(ddb, n), "ResourceNotFoundException"))
        tables[source] = (name, arn)
    for name, _ in tables.values():
        ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name(f"sim2real-xsvc-{prefix}-")
    role_arn = iam.create_role(
        RoleName=role, Tags=tag_list,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="table-access", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": actions,
            "Resource": [arn for _, arn in tables.values()]}]}))

    api = gql_api.create_graphql_api(name=ctx.unique_name(f"sim2real-xsvc-{prefix}-"),
                                     authenticationType="AWS_IAM", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: gql_api.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql_api.start_schema_creation(apiId=api_id, definition=schema.encode())
    status = _until(lambda: gql_api.get_schema_creation_status(apiId=api_id)["status"],
                    lambda s: s in ("SUCCESS", "FAILED"), 120, "schema creation")
    assert status == "SUCCESS", f"schema creation ended {status!r}"

    for source, (name, _) in tables.items():
        gql_api.create_data_source(apiId=api_id, name=source, type="AMAZON_DYNAMODB",
                                   serviceRoleArn=role_arn,
                                   dynamodbConfig={"tableName": name, "awsRegion": ctx.region})
    runtime = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
    for type_name, field, source, code in resolvers:
        gql_api.create_resolver(apiId=api_id, typeName=type_name, fieldName=field, kind="UNIT",
                                dataSourceName=source, runtime=runtime, code=code)
    url, _ = ctx.endpoint_route(api["uris"]["GRAPHQL"])
    return tables, url


def _warm(ctx, url, document, variables, field):
    """Answer of the third consecutive call whose ``field`` is non-null with no error.

    While the new role propagates a resolver can also answer null with no error, so the graded
    calls are sent only after three good answers in a row.
    """
    streak = []

    def _try():
        status, body = _resolve(ctx, url, document, variables())
        good = status == 200 and not body.get("errors") and (body.get("data") or {}).get(field)
        streak[:] = streak + [body] if good else []
        return len(streak)

    _until(_try, lambda n: n >= 3, 150, f"three consecutive non-null {field} answers")
    return streak[-1]



@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """operations.decrement compiles to SET a = a - :by, so on an attribute the item lacks it is
    rejected (not started from 0 as ADD would) and the item stays as it was.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    tables, url = _stand_up(
        ctx, prefix="decr", schema=SCHEMA, sources={"stock": None},
        resolvers=[("Query", "stock", "stock", READ_CODE),
                   ("Mutation", "takeOnHand", "stock", _take_code("onHand")),
                   ("Mutation", "takeReserved", "stock", _take_code("reserved"))],
        actions=["dynamodb:GetItem", "dynamodb:UpdateItem"])
    table = tables["stock"][0]

    item_id = ctx.unique_name("sku-")
    label = f"label-{item_id}"
    key = {"id": {"S": item_id}}
    ddb.put_item(TableName=table, Item={**key, "onHand": {"N": "20"}, "label": {"S": label}})

    read_doc = "query R($id: ID!) { stock(id: $id) { id onHand reserved label } }"
    seen = _warm(ctx, url, read_doc, lambda: {"id": item_id}, "stock")
    assert seen["data"]["stock"]["onHand"] == 20, f"seeded item read back as {seen!r}"

    # Positive control: the same helper on an attribute that holds a number.
    take = "mutation T($id: ID!, $by: Int!) { %s(id: $id, by: $by) { id onHand reserved } }"
    code, ok = _resolve(ctx, url, take % "takeOnHand", {"id": item_id, "by": 3})
    assert code == 200 and not ok.get("errors"), f"decrement of onHand answered {code}: {ok!r}"
    assert ok["data"]["takeOnHand"]["onHand"] == 17, f"decrement(3) of 20 returned {ok!r}"
    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored["onHand"] == {"N": "17"}, f"DynamoDB holds onHand {stored['onHand']!r}, expected 17"

    code, refused = _resolve(ctx, url, take % "takeReserved", {"id": item_id, "by": 3})
    assert code == 200, f"the refused decrement answered HTTP {code}: {refused!r}"
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error for the missing operand, got {refused!r}"
    assert (refused.get("data") or {}).get("takeReserved") is None, (
        f"a refused decrement still returned data: {refused!r}")
    got = (errors[0].get("errorType"), _without_request_suffix(str(errors[0].get("message"))))
    assert got == ("DynamoDB:DynamoDbException", MISSING_OPERAND), (
        f"decrement of an absent attribute failed as {got!r}")

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored == {**key, "onHand": {"N": "17"}, "label": {"S": label}}, (
        f"the refused decrement changed the item: {stored!r}")

    # Restore: once the attribute holds a number the identical call succeeds.
    ddb.update_item(TableName=table, Key=key, UpdateExpression="SET reserved = :five",
                    ExpressionAttributeValues={":five": {"N": "5"}})
    code, after = _resolve(ctx, url, take % "takeReserved", {"id": item_id, "by": 3})
    assert code == 200 and not after.get("errors"), f"decrement after restore answered {code}: {after!r}"
    assert after["data"]["takeReserved"]["reserved"] == 2, f"decrement(3) of 5 returned {after!r}"
    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored["reserved"] == {"N": "2"} and stored["onHand"] == {"N": "17"}, (
        f"after the restored decrement DynamoDB holds {stored!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

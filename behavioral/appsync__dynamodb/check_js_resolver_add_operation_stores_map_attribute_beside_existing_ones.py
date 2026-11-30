"""js-resolver-add-operation-stores-map-attribute-beside-existing-ones."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-resolver-add-operation-stores-map-attribute-beside-existing-ones"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Address { street: String city: String floor: Int }
type Person { id: ID! name: String address: Address }
type Query { person(id: ID!): Person }
type Mutation {
  addAddress(id: ID!, street: String!, city: String!, floor: Int!): Person
  addCityOnly(id: ID!, city: String!): Person
}
schema { query: Query mutation: Mutation }
"""

READ_CODE = """
import { get } from '@aws-appsync/utils/dynamodb';
export function request(ctx) { return get({ key: { id: ctx.args.id }, consistentRead: true }); }
export function response(ctx) { return ctx.result; }
"""

ADD_CODE = """
import { update, operations } from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  const { id, street, city, floor } = ctx.args;
  return update({ key: { id }, update: { address: operations.add({ street, city, floor }) } });
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

ADD_CITY_CODE = """
import { update, operations } from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  return update({ key: { id: ctx.args.id }, update: { address: operations.add({ city: ctx.args.city }) } });
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""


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



@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """operations.add(value) stores the value as a new attribute (a map with typed members) beside
    the item's others; a later add to the same attribute writes the whole new value in its place.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    """
    ddb = ctx.client("dynamodb")
    tables, url = _stand_up(
        ctx, prefix="add", schema=SCHEMA, sources={"people": None},
        resolvers=[("Query", "person", "people", READ_CODE),
                   ("Mutation", "addAddress", "people", ADD_CODE),
                   ("Mutation", "addCityOnly", "people", ADD_CITY_CODE)],
        actions=["dynamodb:GetItem", "dynamodb:UpdateItem"])
    table = tables["people"][0]

    item_id = ctx.unique_name("per-")
    key = {"id": {"S": item_id}}
    name = f"name-{item_id}"
    ddb.put_item(TableName=table, Item={**key, "name": {"S": name}})
    read_doc = "query R($id: ID!) { person(id: $id) { id name address { street city floor } } }"
    seen = _warm(ctx, url, read_doc, lambda: {"id": item_id}, "person")
    assert seen["data"]["person"]["address"] is None, f"the seeded item already had an address: {seen!r}"

    add = ("mutation A($id: ID!, $s: String!, $c: String!, $f: Int!) "
           "{ addAddress(id: $id, street: $s, city: $c, floor: $f) { id name address { street city floor } } }")
    code, added = _resolve(ctx, url, add, {"id": item_id, "s": "123 Any Street", "c": "Anytown", "f": 3})
    assert code == 200 and not added.get("errors"), f"add mutation answered {code}: {added!r}"
    assert added["data"]["addAddress"] == {
        "id": item_id, "name": name,
        "address": {"street": "123 Any Street", "city": "Anytown", "floor": 3}}, (
        f"the add mutation returned {added['data']!r}")

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored == {**key, "name": {"S": name}, "address": {"M": {
        "street": {"S": "123 Any Street"}, "city": {"S": "Anytown"}, "floor": {"N": "3"}}}}, (
        f"after add DynamoDB holds {stored!r}")

    city = "mutation C($id: ID!, $c: String!) { addCityOnly(id: $id, city: $c) { id address { street city floor } } }"
    code, again = _resolve(ctx, url, city, {"id": item_id, "c": "Otherville"})
    assert code == 200 and not again.get("errors"), f"second add answered {code}: {again!r}"
    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored == {**key, "name": {"S": name}, "address": {"M": {"city": {"S": "Otherville"}}}}, (
        f"a second add to address left {stored!r}; the new map should stand alone")

    code, final = _resolve(ctx, url, read_doc, {"id": item_id})
    assert code == 200 and final["data"]["person"]["address"] == {
        "street": None, "city": "Otherville", "floor": None}, (
        f"the resolver read returned {final!r} after the second add")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

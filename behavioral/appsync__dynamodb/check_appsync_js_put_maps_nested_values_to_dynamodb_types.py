"""appsync-js-put-maps-nested-values-to-dynamodb-types."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-put-maps-nested-values-to-dynamodb-types"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb", "iam"]
SLUG = "ptype"

SCHEMA = """schema { query: Query mutation: Mutation }
type Saved { id: ID! }
type Query { ping: String }
type Mutation { saveRecord(id: ID!, title: String!, count: Int!, active: Boolean!): Saved }
"""

SAVE = """import * as ddb from '@aws-appsync/utils/dynamodb';

export function request(ctx) {
  const { id, title, count, active } = ctx.args;
  return ddb.put({
    key: { id },
    item: { title, count, active, note: null, meta: { color: title, size: count }, steps: [count, title] },
  });
}

export function response(ctx) {
  return ctx.result;
}
"""

SAVE_OP = ("mutation S($id: ID!, $title: String!, $count: Int!, $active: Boolean!) "
           "{ saveRecord(id: $id, title: $title, count: $count, active: $active) { id } }")


def _drop(fn, *gone_codes):
    """Run a delete; only the resource's own not-found codes count as already gone."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _wait(read, ok, *, budget_s, what, every_s=2.0):
    """Read until ``ok(value)``; raise naming the last value when the budget runs out."""
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(every_s)


def _graphql(url, headers, query, variables, verify):
    """POST one GraphQL operation; return (HTTP status, decoded JSON body)."""
    resp = requests.post(url, json={"query": query, "variables": variables},
                         headers=headers, timeout=30, verify=verify)
    return resp.status_code, (resp.json() if resp.content else {})


# While a new role propagates, AppSync's assumed credentials can be refused by DynamoDB.
_STALE_ROLE = "The security token included in the request is invalid."


def _settled(url, headers, query, variables, verify):
    """POST, re-sending (bounded) only while the data source role is still propagating."""
    for attempt in range(10):
        status, body = _graphql(url, headers, query, variables, verify)
        if not any((e.get("message") or "").startswith(_STALE_ROLE)
                   for e in body.get("errors") or []):
            return status, body
        time.sleep(min(1.0 * 2 ** attempt, 8.0))
    raise AssertionError(f"the data source role was still refused after 10 attempts: {body!r}")


def _remove_role(iam, name):
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _stand_up(ctx, keys, actions, resolvers):
    """Table, role, API, data source and resolvers; return (ddb, table, url, headers)."""
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")
    label = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name(f"sim2real-xsvc-{SLUG}-")
    arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=label,
        KeySchema=[{"AttributeName": n, "KeyType": k} for n, k, _t in keys],
        AttributeDefinitions=[{"AttributeName": n, "AttributeType": t} for n, _k, t in keys],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_drop(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name(f"sim2real-xsvc-{SLUG}-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=label,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="table-access", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": arn}]}))

    api = gql.create_graphql_api(name=ctx.unique_name(f"sim2real-xsvc-{SLUG}-"),
                                 authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_drop(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    state = _wait(lambda: gql.get_schema_creation_status(apiId=api_id)["status"],
                  lambda s: s in ("SUCCESS", "FAILED"), budget_s=120, what="schema creation")
    assert state == "SUCCESS", f"schema creation ended {state!r}"

    source = ctx.unique_name(SLUG).replace("-", "_")
    gql.create_data_source(apiId=api_id, name=source, type="AMAZON_DYNAMODB",
                           serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for type_name, field, code in resolvers:
        gql.create_resolver(apiId=api_id, typeName=type_name, fieldName=field,
                            dataSourceName=source, code=code,
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    url, route = ctx.endpoint_route(api["uris"]["GRAPHQL"])
    return ddb, table, url, {"x-api-key": key, **route}


def _warm(ctx, url, headers, query, variables, ok):
    """Wait for three consecutive clean answers, so the data source role has taken effect."""
    seen = []

    def probe():
        status, body = _graphql(url, headers, query, variables, ctx.http_verify)
        seen.append(status == 200 and not body.get("errors") and ok(body.get("data") or {}))
        return seen[-3:], body

    _wait(probe, lambda r: r[0] == [True, True, True], budget_s=180, every_s=2.0,
          what="three consecutive clean answers once the data source role takes effect")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """ddb.put in a JS resolver issues a PutItem whose item carries each JavaScript value as its
    DynamoDB type: string S, number N, boolean BOOL, null NULL, object M and array L.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/built-in-modules.html
    """
    ddb, table, url, headers = _stand_up(
        ctx, [("id", "HASH", "S")], ["dynamodb:PutItem"], [("Mutation", "saveRecord", SAVE)])

    warm_id = ctx.unique_name("warm-")
    _warm(ctx, url, headers, SAVE_OP, {"id": warm_id, "title": "w", "count": 0, "active": False},
          lambda d: (d.get("saveRecord") or {}).get("id") == warm_id)

    rec_id = ctx.unique_name("rec-")
    title = ctx.unique_name("title-")
    status, body = _settled(url, headers, SAVE_OP,
                            {"id": rec_id, "title": title, "count": 7, "active": True},
                            ctx.http_verify)
    assert status == 200 and not body.get("errors"), f"saveRecord failed: {status} {body!r}"
    assert body["data"]["saveRecord"] == {"id": rec_id}, f"saveRecord answered {body['data']!r}"

    item = ddb.get_item(TableName=table, Key={"id": {"S": rec_id}}, ConsistentRead=True).get("Item")
    assert item is not None, f"saveRecord answered {body!r} but DynamoDB holds no item for it"
    want = {
        "id": {"S": rec_id},
        "title": {"S": title},
        "count": {"N": "7"},
        "active": {"BOOL": True},
        "note": {"NULL": True},
        "meta": {"M": {"color": {"S": title}, "size": {"N": "7"}}},
        "steps": {"L": [{"N": "7"}, {"S": title}]},
    }
    assert item == want, f"the stored item is {item!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

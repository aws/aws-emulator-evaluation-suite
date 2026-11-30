"""appsync-js-scan-limit-counts-items-read-before-the-filter."""

from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-scan-limit-counts-items-read-before-the-filter"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_SDL = """
type Query { sweep(kind: String!, limit: Int!, nextToken: String): AWSJSON }
schema { query: Query }
"""

_CODE = """
import { util } from '@aws-appsync/utils';
import * as ddb from '@aws-appsync/utils/dynamodb';

export function request(ctx) {
  return ddb.scan({
    limit: ctx.args.limit,
    nextToken: ctx.args.nextToken,
    consistentRead: true,
    filter: { kind: { eq: ctx.args.kind } },
    projection: ['id', 'size'],
  });
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return { items: ctx.result.items, nextToken: ctx.result.nextToken };
}
"""

_QUERY = "query S($k: String!, $l: Int!, $t: String) { sweep(kind: $k, limit: $l, nextToken: $t) }"


def _guard(undo, *gone):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _wait(read, done, what, budget_s=120.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value when out of time."""
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _drop_api(appsync, api_id):
    appsync.delete_graphql_api(apiId=api_id)

    def gone():
        try:
            appsync.get_graphql_api(apiId=api_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return True
            raise
        return False

    _wait(gone, bool, f"deletion of GraphQL API {api_id}", budget_s=60.0)


def _drop_table(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _table(ctx, ddb, kind, tag_list):
    name = ctx.unique_name(f"sim2real-xsvc-{kind}-")
    arn = ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=tag_list,
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_guard(lambda: _drop_table(ddb, name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn






def _propagating(error):
    """True for the answers a just-created data-source role gives before IAM has propagated it."""
    message = error.get("message", "")
    if error.get("errorType") == "Unauthorized":
        return message.startswith("Unable to assume role")
    return error.get("errorType") == "DynamoDB:DynamoDbException" and message.startswith(
        "The security token included in the request is invalid."
    )


def _ask(ctx, url, key, query, variables):
    """One GraphQL POST, repeated only while the new data-source role is still propagating."""
    last = None
    pause = 2.0
    for _ in range(10):
        try:
            resp = requests.post(
                url, json={"query": query, "variables": variables},
                headers={"x-api-key": key}, verify=ctx.http_verify, timeout=30,
            )
        except requests.ConnectionError as exc:
            last = {"connection": str(exc)[:200]}
        else:
            assert resp.status_code == 200, (
                f"GraphQL POST answered {resp.status_code}: {resp.text[:400]!r}"
            )
            last = resp.json()
            errors = last.get("errors") or []
            if not errors or not _propagating(errors[0]):
                return last
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    raise AssertionError(f"AppSync never assumed the data-source role; last answer {last!r}")


def _answer(ctx, url, key, query, variables):
    """The data of a GraphQL request that must succeed."""
    body = _ask(ctx, url, key, query, variables)
    assert not body.get("errors"), f"the request {variables!r} was refused: {body!r}"
    return body

@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JS resolver's scan applies its limit to the items read before its filter, so pages hold
    fewer matches than the limit, yet following nextToken yields each match once, projected.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/built-in-modules.html
    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/dynamodb-scan.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    table, table_arn = _table(ctx, ddb, "bins", tag_list)

    role = ctx.unique_name("sim2real-xsvc-bins-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=tag_list,
    )["Role"]["Arn"]
    ctx.on_cleanup(_guard(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="scan-bins",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "dynamodb:Scan", "Resource": table_arn}],
        }),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-bins-api-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_guard(lambda: _drop_api(appsync, api_id), "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    schema = _wait(
        lambda: appsync.get_schema_creation_status(apiId=api_id),
        lambda r: r["status"] in ("SUCCESS", "FAILED"),
        "schema creation",
    )
    assert schema["status"] == "SUCCESS", f"schema creation ended {schema!r}"
    appsync.create_data_source(
        apiId=api_id, name="bins", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="sweep", dataSourceName="bins",
        kind="UNIT", runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_CODE,
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # Seven items, four of them bolts: a limit of 3 reads them in three pages of 3, 3 and 1.
    expected = {}
    for n in range(7):
        item_id = ctx.unique_name(f"bin{n}-")
        kind = "bolt" if n % 2 == 0 else "nut"
        ddb.put_item(TableName=table, Item={
            "id": {"S": item_id}, "kind": {"S": kind}, "size": {"N": str(10 + n)},
            "note": {"S": f"shelf {n}"},
        })
        if kind == "bolt":
            expected[item_id] = {"id": item_id, "size": 10 + n}

    first = _answer(ctx, url, key, _QUERY, {"k": "bolt", "l": 3, "t": None})
    pages = [json.loads(first["data"]["sweep"])]
    while pages[-1]["nextToken"] and len(pages) < 6:
        token = pages[-1]["nextToken"]
        page = _answer(ctx, url, key, _QUERY, {"k": "bolt", "l": 3, "t": token})
        pages.append(json.loads(page["data"]["sweep"]))

    assert pages[-1]["nextToken"] is None, f"the scan still had a nextToken after 6 pages: {pages!r}"
    assert len(pages) == 3, (
        f"seven items read three at a time took {len(pages)} page(s): {pages!r}; a limit applied "
        f"after the filter would take two"
    )
    sizes = [len(p["items"]) for p in pages]
    assert all(s <= 3 for s in sizes) and sum(sizes) == 4, f"pages held {sizes!r} bolts"
    seen = [item["id"] for p in pages for item in p["items"]]
    assert sorted(seen) == sorted(expected), f"the pages returned ids {seen!r}, not each bolt once"
    for page in pages:
        for item in page["items"]:
            assert item == expected[item["id"]], (
                f"a scanned item came back as {item!r}; expected only its id and size"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

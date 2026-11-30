"""appsync-js-batch-get-projection-trims-only-its-own-table."""

from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-batch-get-projection-trims-only-its-own-table"
GROUP = "graphql"
SERVICES = ["appsync", "dynamodb"]

_SDL = """
type Query { fetch(partIds: [ID!]!, binIds: [ID!]!): AWSJSON }
schema { query: Query }
"""

# The projection names attributes only for the parts table; the bins table carries none.
_CODE = """
import { util } from '@aws-appsync/utils';
import * as ddb from '@aws-appsync/utils/dynamodb';

export function request(ctx) {
  const tables = {};
  tables[ctx.env.PARTS] = {
    keys: ctx.args.partIds.map((id) => ({ id })),
    consistentRead: true,
    projection: ['id', 'weight'],
  };
  tables[ctx.env.BINS] = {
    keys: ctx.args.binIds.map((id) => ({ id })),
    consistentRead: true,
  };
  return ddb.batchGet({ tables });
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return {
    parts: ctx.result.data[ctx.env.PARTS],
    bins: ctx.result.data[ctx.env.BINS],
  };
}
"""

_QUERY = "query F($p: [ID!]!, $b: [ID!]!) { fetch(partIds: $p, binIds: $b) }"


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
    """A JS resolver's batchGet returns, per table and in key order, only the attributes that
    table's projection array names; a table given no projection returns whole items.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/built-in-modules.html
    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/dynamodb-projections.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    parts, parts_arn = _table(ctx, ddb, "parts", tag_list)
    bins, bins_arn = _table(ctx, ddb, "bins", tag_list)

    role = ctx.unique_name("sim2real-xsvc-parts-role-")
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
        PolicyName="batch-read",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "dynamodb:BatchGetItem",
                           "Resource": [parts_arn, bins_arn]}],
        }),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-parts-api-"),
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

    env = {"PARTS": parts, "BINS": bins}
    appsync.put_graphql_api_environment_variables(apiId=api_id, environmentVariables=env)
    stored_env = appsync.get_graphql_api_environment_variables(apiId=api_id)["environmentVariables"]
    assert stored_env == env, f"the API holds environment variables {stored_env!r}, expected {env!r}"

    appsync.create_data_source(
        apiId=api_id, name="parts", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": parts, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="fetch", dataSourceName="parts",
        kind="UNIT", runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_CODE,
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    bolt, nut, crate = ctx.unique_name("bolt-"), ctx.unique_name("nut-"), ctx.unique_name("bin-")
    ddb.put_item(TableName=parts, Item={
        "id": {"S": bolt}, "weight": {"N": "12"}, "maker": {"S": "acme"}, "secret": {"S": "b-1"},
    })
    ddb.put_item(TableName=parts, Item={
        "id": {"S": nut}, "weight": {"N": "3"}, "maker": {"S": "zenith"},
    })
    ddb.put_item(TableName=bins, Item={
        "id": {"S": crate}, "aisle": {"N": "7"}, "label": {"S": "fasteners"},
    })
    missing = ctx.unique_name("ghost-")

    answer = _answer(ctx, url, key, _QUERY, {"p": [nut, missing, bolt], "b": [crate]})
    got = json.loads(answer["data"]["fetch"])

    assert got["parts"] == [{"id": nut, "weight": 3}, None, {"id": bolt, "weight": 12}], (
        f"the projected parts table answered {got['parts']!r}; expected only id and weight, "
        f"in key order, with null for the key that has no item"
    )
    assert got["bins"] == [{"id": crate, "aisle": 7, "label": "fasteners"}], (
        f"the unprojected bins table answered {got['bins']!r}; expected the whole item"
    )

    # The projection trims only what the resolver returns, never the stored item.
    whole = ddb.get_item(TableName=parts, Key={"id": {"S": bolt}}, ConsistentRead=True)["Item"]
    assert set(whole) == {"id", "weight", "maker", "secret"}, (
        f"the stored part holds attributes {sorted(whole)!r} after the projected read"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

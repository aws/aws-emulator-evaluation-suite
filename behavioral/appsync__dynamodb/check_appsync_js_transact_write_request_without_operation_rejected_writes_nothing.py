"""appsync-js-transact-write-request-without-operation-rejected-writes-nothing."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-transact-write-request-without-operation-rejected-writes-nothing"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """schema { query: Query mutation: Mutation }
type Query { health: String }
type Mutation {
  fileBoth(left: ID!, right: ID!): String
  fileBothBare(left: ID!, right: ID!): String
}
"""

# __TABLE__ is replaced by the check's table; __HEAD__ by the request's leading fields.
JS_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const row = (bin, drawer) => ({
    table: '__TABLE__',
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ bin }),
    attributeValues: util.dynamodb.toMapValues({ drawer }),
  });
  return { __HEAD__ transactItems: [row(ctx.args.left, 'upper'), row(ctx.args.right, 'lower')] };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.keys.map((k) => k.bin).join('+');
}
"""

FILED = "mutation F($l: ID!, $r: ID!) { fileBoth(left: $l, right: $r) }"
BARE = "mutation F($l: ID!, $r: ID!) { fileBothBare(left: $l, right: $r) }"


def _undo(fn, *absent):
    """A teardown calling ``fn``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


def _bound(ctx, want_s):
    """``want_s`` held inside what the runner still allows, never under 10 s."""
    left = ctx.time_left()
    return want_s if left is None else max(10.0, min(want_s, left - 30.0))


def _gql(ctx, url, key, query, variables):
    """One GraphQL POST with the API key; the decoded body."""
    resp = requests.post(url, json={"query": query, "variables": variables},
                         headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify)
    assert resp.status_code == 200, f"GraphQL POST gave HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _drawer(ddb, table, bin_id):
    """The stored drawer for ``bin_id`` by a strongly consistent read, or None when absent."""
    item = ddb.get_item(TableName=table, Key={"bin": {"S": bin_id}}, ConsistentRead=True).get("Item")
    return None if item is None else item["drawer"]["S"]


def _remove_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JS resolver's TransactWriteItems request object without its required operation field is
    refused and stores neither item; the same object naming TransactWriteItems stores both.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transact-write-items.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/tutorial-dynamodb-transact-js.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    label = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-jstw-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=label,
        KeySchema=[{"AttributeName": "bin", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "bin", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_undo(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-jstw-")
    role_arn = iam.create_role(
        RoleName=role, Tags=label,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="file-items", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-jstw-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + _bound(ctx, 120)
    while (state := appsync.get_schema_creation_status(apiId=api_id)["status"]) not in ("SUCCESS", "FAILED"):
        assert time.monotonic() < deadline, f"schema creation was still {state!r} at the deadline"
        time.sleep(1.0)
    assert state == "SUCCESS", f"schema creation ended {state!r}"

    appsync.create_data_source(apiId=api_id, name="bins", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, head in (("fileBoth", "operation: 'TransactWriteItems',"), ("fileBothBare", "")):
        appsync.create_resolver(
            apiId=api_id, typeName="Mutation", fieldName=field, dataSourceName="bins",
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
            code=JS_CODE.replace("__TABLE__", table).replace("__HEAD__", head))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # The control waits out IAM propagation of the data source role, the only thing it retries on.
    deadline = time.monotonic() + _bound(ctx, 120)
    for attempt in range(10):
        body = _gql(ctx, url, key, FILED, {"l": "b-1", "r": "b-2"})
        if not body.get("errors"):
            break
        assert time.monotonic() < deadline, f"the control still failed at the deadline: {body!r}"
        time.sleep(min(2.0 * 2 ** attempt, 15.0))
    assert not body.get("errors"), f"the control failed after 10 attempts: {body!r}"
    assert body["data"]["fileBoth"] == "b-1+b-2", f"the control returned keys {body['data']['fileBoth']!r}"
    stored = (_drawer(ddb, table, "b-1"), _drawer(ddb, table, "b-2"))
    assert stored == ("upper", "lower"), f"after the control the table holds drawers {stored!r}"

    body = _gql(ctx, url, key, BARE, {"l": "b-3", "r": "b-4"})
    errors = body.get("errors") or []
    assert len(errors) == 1, f"the request without operation must carry exactly one error: {body!r}"
    seen = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    expected = ("Code", "Value for field '$[operation]' not found.", ["fileBothBare"])
    assert seen == expected, f"the refusal was {seen!r}, expected {expected!r}"
    assert body["data"]["fileBothBare"] is None, (
        f"the refused request still returned keys {body['data']['fileBothBare']!r}")
    stored = (_drawer(ddb, table, "b-3"), _drawer(ddb, table, "b-4"))
    assert stored == (None, None), f"the refused request stored drawers {stored!r}"

    body = _gql(ctx, url, key, FILED, {"l": "b-3", "r": "b-4"})
    assert not body.get("errors"), f"the same keys under the named request were refused: {body!r}"
    stored = (_drawer(ddb, table, "b-3"), _drawer(ddb, table, "b-4"))
    assert stored == ("upper", "lower"), f"the named request on the refused keys stored {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""appsync-js-transact-write-request-missing-operation-rejected-writes-nothing."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-transact-write-request-missing-operation-rejected-writes-nothing"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """schema { query: Query mutation: Mutation }
type Query { health: String }
type Mutation {
  pairUp(first: ID!, second: ID!): [ID]
  pairUpNoOperation(first: ID!, second: ID!): [ID]
}
"""

# __TABLE__ is the check's table; __HEAD__ is the request's top-level operation entry, or nothing.
CODE = """import { util } from '@aws-appsync/utils';

function stow(pk, bin) {
  return {
    table: '__TABLE__',
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ pk }),
    attributeValues: util.dynamodb.toMapValues({ bin }),
  };
}

export function request(ctx) {
  return {
    __HEAD__
    transactItems: [stow(ctx.args.first, 'east'), stow(ctx.args.second, 'west')],
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.keys.map((k) => k.pk);
}
"""

WITH_OP = "mutation W($a: ID!, $b: ID!) { pairUp(first: $a, second: $b) }"
WITHOUT_OP = "mutation W($a: ID!, $b: ID!) { pairUpNoOperation(first: $a, second: $b) }"


def _teardown(undo, *not_found):
    """A cleanup that is quiet only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _within(ctx, want_s):
    """A wait no longer than the check's remaining time allows, never under 10 s."""
    left = ctx.time_left()
    return want_s if left is None else max(10.0, min(want_s, left - 30.0))


def _graphql(ctx, url, query, variables):
    """POST a GraphQL operation signed with SigV4 for appsync and return the decoded body."""
    payload = json.dumps({"query": query, "variables": variables})
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="POST", url=url, data=payload,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(req)
    resp = requests.post(url, data=payload, headers=dict(req.headers), timeout=30,
                         verify=ctx.http_verify)
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _only_error(body):
    """(errorType, message, path) of the one GraphQL error; a body with none raises."""
    errors = body.get("errors")
    if not errors:
        raise AssertionError(f"the request was expected to be refused but succeeded: {body!r}")
    assert len(errors) == 1, f"expected exactly one GraphQL error, got {errors!r}"
    return errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path")


def _bin(ddb, table, pk):
    """The stored item's bin read with a strongly consistent GetItem, or None when absent."""
    item = ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")
    return None if item is None else item["bin"]["S"]


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JavaScript resolver's TransactWriteItems request object without its required top-level
    operation is refused and writes neither item; the same object naming TransactWriteItems writes both.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-write-items.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-jstw-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=marker,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-jstw-")
    role_arn = iam.create_role(
        RoleName=role, Tags=marker,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="put-items", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}]}))

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-jstw-"),
                                 authenticationType="AWS_IAM", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    end = time.monotonic() + _within(ctx, 120)
    while (state := gql.get_schema_creation_status(apiId=api_id)["status"]) not in ("SUCCESS", "FAILED"):
        assert time.monotonic() < end, f"schema creation still {state!r} at the deadline"
        time.sleep(1.0)
    assert state == "SUCCESS", f"schema creation ended {state!r}"

    gql.create_data_source(apiId=api_id, name="bins", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, head in (("pairUp", "operation: 'TransactWriteItems',"), ("pairUpNoOperation", "")):
        gql.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field, dataSourceName="bins",
                            code=CODE.replace("__TABLE__", table).replace("__HEAD__", head),
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # Positive control first; the data source role is usable only once IAM has propagated it.
    end = time.monotonic() + _within(ctx, 120)
    for attempt in range(10):
        body = _graphql(ctx, url, WITH_OP, {"a": "crate-1", "b": "crate-2"})
        if not body.get("errors"):
            break
        assert time.monotonic() < end, f"the request naming its operation still failed: {body!r}"
        time.sleep(min(2.0 * 2 ** attempt, 15.0))
    assert not body.get("errors"), f"the request naming its operation failed 10 times: {body!r}"
    assert body["data"]["pairUp"] == ["crate-1", "crate-2"], f"pairUp answered {body['data']!r}"
    stored = (_bin(ddb, table, "crate-1"), _bin(ddb, table, "crate-2"))
    assert stored == ("east", "west"), f"after the control the table holds bins {stored!r}"

    body = _graphql(ctx, url, WITHOUT_OP, {"a": "crate-3", "b": "crate-4"})
    got = _only_error(body)
    want = ("Code", "Value for field '$[operation]' not found.", ["pairUpNoOperation"])
    assert got == want, f"the request without its operation was refused as {got!r}, expected {want!r}"
    assert body["data"]["pairUpNoOperation"] is None, f"the refused request returned {body['data']!r}"
    stored = (_bin(ddb, table, "crate-3"), _bin(ddb, table, "crate-4"))
    assert stored == (None, None), f"the refused request wrote bins {stored!r}"

    body = _graphql(ctx, url, WITH_OP, {"a": "crate-3", "b": "crate-4"})
    assert not body.get("errors"), f"the same keys with the operation named were refused: {body!r}"
    stored = (_bin(ddb, table, "crate-3"), _bin(ddb, table, "crate-4"))
    assert stored == ("east", "west"), f"naming the operation left bins {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""appsync-js-transact-write-item-over-400kb-rejected-writes-neither-item."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-transact-write-item-over-400kb-rejected-writes-neither-item"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

#: DynamoDB's fixed item size limit, 400 KB, counted as attribute name plus value bytes.
ITEM_LIMIT = 400 * 1024

SCHEMA = """schema { query: Query mutation: Mutation }
type Query { health: String }
type Mutation { stash(small: ID!, large: ID!, blob: String!): [ID] }
"""

# __TABLE__ is the check's table; the large item's blob is the GraphQL argument as sent.
CODE = """import { util } from '@aws-appsync/utils';

function put(pk, attrs) {
  return {
    table: '__TABLE__',
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ pk }),
    attributeValues: util.dynamodb.toMapValues(attrs),
  };
}

export function request(ctx) {
  return {
    operation: 'TransactWriteItems',
    transactItems: [
      put(ctx.args.small, { tag: 'k' }),
      put(ctx.args.large, { blob: ctx.args.blob }),
    ],
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.keys.map((k) => k.pk);
}
"""

STASH = "mutation S($s: ID!, $l: ID!, $b: String!) { stash(small: $s, large: $l, blob: $b) }"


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
    resp = requests.post(url, data=payload, headers=dict(req.headers), timeout=60,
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


def _fill_for(pk):
    """The blob length that makes the item {pk, blob} exactly ITEM_LIMIT bytes."""
    return ITEM_LIMIT - len("pk") - len(pk.encode()) - len("blob")


def _stored(ddb, table, pk):
    """The stored item read with a strongly consistent GetItem, or None when absent."""
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Through a TransactWriteItems resolver DynamoDB's 400 KB item limit applies: an item of exactly
    400 KB commits beside a small one, and one byte more refuses the transaction, writing neither.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-transact-write-items.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-jsbig-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=marker,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-jsbig-")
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

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-jsbig-"),
                                 authenticationType="AWS_IAM", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    end = time.monotonic() + _within(ctx, 120)
    while (state := gql.get_schema_creation_status(apiId=api_id)["status"]) not in ("SUCCESS", "FAILED"):
        assert time.monotonic() < end, f"schema creation still {state!r} at the deadline"
        time.sleep(1.0)
    assert state == "SUCCESS", f"schema creation ended {state!r}"

    gql.create_data_source(apiId=api_id, name="stash", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    gql.create_resolver(apiId=api_id, typeName="Mutation", fieldName="stash", dataSourceName="stash",
                        code=CODE.replace("__TABLE__", table),
                        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # The item at the limit is the legal neighbour and goes first: the data source role is usable
    # only once IAM has propagated it.
    at = {"s": "lid-a", "l": "box-a", "b": "q" * _fill_for("box-a")}
    end = time.monotonic() + _within(ctx, 120)
    for attempt in range(10):
        body = _graphql(ctx, url, STASH, at)
        if not body.get("errors"):
            break
        assert time.monotonic() < end, f"the transaction at the item limit still failed: {body!r}"
        time.sleep(min(2.0 * 2 ** attempt, 15.0))
    assert not body.get("errors"), f"the transaction at the item limit failed 10 times: {body!r}"
    assert body["data"]["stash"] == ["lid-a", "box-a"], f"the transaction answered {body['data']!r}"
    big = _stored(ddb, table, "box-a")
    assert big is not None and big["blob"]["S"] == at["b"], (
        f"the 400 KB item was stored with a blob of {len(big['blob']['S']) if big else None!r} bytes")
    assert _stored(ddb, table, "lid-a") == {"pk": {"S": "lid-a"}, "tag": {"S": "k"}}, (
        f"the small item beside it reads {_stored(ddb, table, 'lid-a')!r}")

    over = {"s": "lid-b", "l": "box-b", "b": "q" * (_fill_for("box-b") + 1)}
    body = _graphql(ctx, url, STASH, over)
    error_type, message, path = _only_error(body)
    # The message ends with the DynamoDB request id, an identifier graded only by its shape.
    found = re.search(r"Request ID: ([A-Za-z0-9-]+)\)", message or "")
    assert found, f"the refusal message names no DynamoDB request id: {message!r}"
    got = (error_type, message, path)
    want = ("DynamoDB:DynamoDbException",
            "Item size has exceeded the maximum allowed size (Service: DynamoDb, Status Code: 400, "
            f"Request ID: {found.group(1)}) (SDK Attempt Count: 1)", ["stash"])
    assert got == want, f"the transaction one byte over was refused as {got!r}, expected {want!r}"
    assert body["data"]["stash"] is None, f"the refused transaction returned {body['data']!r}"
    left = (_stored(ddb, table, "lid-b"), _stored(ddb, table, "box-b"))
    assert left == (None, None), (
        f"the refused transaction wrote items present={[x is not None for x in left]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

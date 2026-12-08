"""appsync-vtl-update-expression-value-without-type-rejected-item-unchanged."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-update-expression-value-without-type-rejected-item-unchanged"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """schema { query: Query mutation: Mutation }
type Query { health: String }
type Mutation {
  paint(pk: ID!, colour: String!): String
  paintBare(pk: ID!, colour: String!): String
}
"""

# %VALUE% is how the one expression value :c is written: typed, or as a bare JSON string.
UPDATE = """{
  "version": "2018-05-29",
  "operation": "UpdateItem",
  "key": { "pk": $util.dynamodb.toDynamoDBJson($ctx.args.pk) },
  "update": {
    "expression": "SET #c = :c",
    "expressionNames": { "#c": "colour" },
    "expressionValues": { ":c": %VALUE% }
  }
}"""

RESPONSE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result.colour)"""

TYPED = "$util.dynamodb.toDynamoDBJson($ctx.args.colour)"
BARE = "$util.toJson($ctx.args.colour)"

PAINT = "mutation P($k: ID!, $c: String!) { paint(pk: $k, colour: $c) }"
PAINT_BARE = "mutation P($k: ID!, $c: String!) { paintBare(pk: $k, colour: $c) }"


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


def _colour(ddb, table, pk):
    """The stored colour read with a strongly consistent GetItem, or None when the item is absent."""
    item = ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")
    return None if item is None else item["colour"]["S"]


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL UpdateItem whose expressionValues entry is a bare JSON string rather than a typed value
    is refused and leaves the item as stored, while the same update with a typed value applies.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-updateitem.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-vtev-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=marker,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    for pk in ("wall", "door"):
        ddb.put_item(TableName=table, Item={"pk": {"S": pk}, "colour": {"S": "grey"}})

    role = ctx.unique_name("sim2real-xsvc-vtev-")
    role_arn = iam.create_role(
        RoleName=role, Tags=marker,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="update-items", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:UpdateItem", "Resource": table_arn}]}))

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-vtev-"),
                                 authenticationType="AWS_IAM", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    end = time.monotonic() + _within(ctx, 120)
    while (state := gql.get_schema_creation_status(apiId=api_id)["status"]) not in ("SUCCESS", "FAILED"):
        assert time.monotonic() < end, f"schema creation still {state!r} at the deadline"
        time.sleep(1.0)
    assert state == "SUCCESS", f"schema creation ended {state!r}"

    gql.create_data_source(apiId=api_id, name="walls", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, value in (("paint", TYPED), ("paintBare", BARE)):
        gql.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field, dataSourceName="walls",
                            requestMappingTemplate=UPDATE.replace("%VALUE%", value),
                            responseMappingTemplate=RESPONSE)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # Positive control first; the data source role is usable only once IAM has propagated it.
    end = time.monotonic() + _within(ctx, 120)
    for attempt in range(10):
        body = _graphql(ctx, url, PAINT, {"k": "wall", "c": "teal"})
        if not body.get("errors"):
            break
        assert time.monotonic() < end, f"the typed update still failed: {body!r}"
        time.sleep(min(2.0 * 2 ** attempt, 15.0))
    assert not body.get("errors"), f"the typed update failed 10 times: {body!r}"
    assert body["data"]["paint"] == "teal", f"the typed update answered {body['data']!r}"
    assert _colour(ddb, table, "wall") == "teal", (
        f"after the typed update the wall is {_colour(ddb, table, 'wall')!r}")

    body = _graphql(ctx, url, PAINT_BARE, {"k": "door", "c": "teal"})
    got = _only_error(body)
    want = ("MappingTemplate",
            "Expected JSON object for attribute value '$[update][expressionValues][:c]' but got "
            "'STRING' instead.", ["paintBare"])
    assert got == want, f"the bare expression value was refused as {got!r}, expected {want!r}"
    assert body["data"]["paintBare"] is None, f"the refused update returned {body['data']!r}"
    assert _colour(ddb, table, "door") == "grey", (
        f"the refused update changed the door to {_colour(ddb, table, 'door')!r}")

    body = _graphql(ctx, url, PAINT, {"k": "door", "c": "teal"})
    assert not body.get("errors"), f"the same update with a typed value was refused: {body!r}"
    assert _colour(ddb, table, "door") == "teal", (
        f"the typed update left the door {_colour(ddb, table, 'door')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

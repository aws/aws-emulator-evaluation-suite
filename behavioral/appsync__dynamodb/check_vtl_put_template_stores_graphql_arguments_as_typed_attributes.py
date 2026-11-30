"""vtl-put-template-stores-graphql-arguments-as-typed-attributes."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-put-template-stores-graphql-arguments-as-typed-attributes"
GROUP = "type-system"
SERVICES = ["appsync", "dynamodb"]

SDL = """
input PlaceIn { city: String! zip: Int! }
input MemberIn {
  name: String!
  age: Int!
  score: Float!
  active: Boolean!
  labels: [String!]!
  place: PlaceIn!
  nickname: String
}
type Member { id: ID! name: String age: Int tag: String }
type Query { ping: String }
type Mutation { addMember(id: ID!, input: MemberIn!): Member }
schema { query: Query mutation: Mutation }
"""

# The key comes from toDynamoDBJson, the attributes from toMapValues, and "tag" from a plain
# ${ctx.args.id} substitution inside a hand-typed string value.
REQUEST = """#set($attrs = $util.dynamodb.toMapValues($ctx.args.input))
$util.qr($attrs.put("tag", { "S": "member-${ctx.args.id}" }))
{
  "version": "2017-02-28",
  "operation": "PutItem",
  "key": { "id": $util.dynamodb.toDynamoDBJson($ctx.args.id) },
  "attributeValues": $util.toJson($attrs)
}"""

RESPONSE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)"""

MUTATION = "mutation M($id: ID!, $in: MemberIn!) { addMember(id: $id, input: $in) { id name age tag } }"


def _ignore_gone(undo, *codes: str):
    """Cleanup that returns only on the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _remaining(ctx, keep: float = 30.0) -> float:
    left = ctx.time_left()
    return max(10.0, (left if left is not None else 300.0) - keep)


def _remove_table(ctx, ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    attempts = max(3, int(_remaining(ctx, 5.0) // 2))
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": attempts}
    )


def _remove_role(iam, name: str) -> None:
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _send(ctx, url: str, key: str, variables: dict) -> dict:
    resp = requests.post(
        ctx.endpoint_url(url),
        json={"query": MUTATION, "variables": variables},
        headers={"x-api-key": key},
        timeout=30,
        verify=ctx.http_verify,
    )
    return resp.json()


def _send_once_role_works(ctx, url: str, key: str, variables: dict) -> dict:
    """Resend the first mutation only while the new service role is not assumable yet."""
    stop = time.monotonic() + min(120.0, _remaining(ctx))
    answer: dict = {}
    for attempt in range(8):
        answer = _send(ctx, url, key, variables)
        text = json.dumps(answer.get("errors") or []).lower()
        if "assume" not in text and "not authorized" not in text:
            return answer
        if time.monotonic() > stop:
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    return answer


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL PutItem template substitutes the GraphQL arguments into DynamoDB typed JSON: strings are
    stored as S, Int and Float as N, Boolean as BOOL, lists as L, input objects as M, null as NULL.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-typed-values-request.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-typed-")
    role = ctx.unique_name("sim2real-xsvc-typed-role-")

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
             "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_gone(lambda: _remove_role(iam, role), "NoSuchEntity"))

    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(lambda: _remove_table(ctx, ddb, table))
    iam.put_role_policy(
        RoleName=role, PolicyName="member-writes",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["dynamodb:PutItem"], "Resource": table_arn}]}),
    )
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-typed-api-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_ignore_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    stop = time.monotonic() + min(120.0, _remaining(ctx))
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE", "FAILED"):
            break
        assert time.monotonic() < stop, f"schema creation did not finish: {state!r}"
        time.sleep(1.0)
    assert state["status"] in ("SUCCESS", "ACTIVE"), f"schema was refused: {state!r}"

    appsync.create_data_source(
        apiId=api_id, name="members", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="addMember", dataSourceName="members",
        requestMappingTemplate=REQUEST, responseMappingTemplate=RESPONSE,
    )

    member_id = ctx.unique_name("m-")
    age = len(member_id) + 20
    member = {
        "name": "Ana", "age": age, "score": 2.5, "active": True,
        "labels": ["red", "blue"], "place": {"city": "Lisbon", "zip": 1100},
        "nickname": None,
    }
    answer = _send_once_role_works(ctx, api["uris"]["GRAPHQL"], key, {"id": member_id, "in": member})
    assert "errors" not in answer, f"addMember failed: {answer.get('errors')!r}"
    assert answer["data"]["addMember"] == {
        "id": member_id, "name": "Ana", "age": age, "tag": f"member-{member_id}",
    }, f"addMember returned {answer['data']!r}"

    stored = ddb.get_item(TableName=table, Key={"id": {"S": member_id}}, ConsistentRead=True).get("Item")
    assert stored is not None, "the PutItem the template described left no item in the table"
    expected = {
        "id": {"S": member_id},
        "tag": {"S": f"member-{member_id}"},
        "name": {"S": "Ana"},
        "age": {"N": str(age)},
        "active": {"BOOL": True},
        "labels": {"L": [{"S": "red"}, {"S": "blue"}]},
        "place": {"M": {"city": {"S": "Lisbon"}, "zip": {"N": "1100"}}},
        "nickname": {"NULL": True},
    }
    score = stored.pop("score", None)
    assert stored == expected, f"DynamoDB holds {stored!r}, expected {expected!r}"
    assert score is not None and set(score) == {"N"}, f"the Float argument was stored as {score!r}"
    assert float(score["N"]) == 2.5, f"the Float argument was stored as {score!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

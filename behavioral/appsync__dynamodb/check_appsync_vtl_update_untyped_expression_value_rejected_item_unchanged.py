"""appsync-vtl-update-untyped-expression-value-rejected-item-unchanged."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-update-untyped-expression-value-rejected-item-unchanged"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """schema { query: Query mutation: Mutation }
type Query { status: String }
type Mutation {
  dim(lamp: ID!, watts: Int!): Int
  dimLoose(lamp: ID!, watts: Int!): Int
}
"""

# <<VALUE>> is the expression value the request hands DynamoDB for :w.
UPDATE = """{
  "version": "2018-05-29",
  "operation": "UpdateItem",
  "key": { "lamp": $util.dynamodb.toDynamoDBJson($ctx.args.lamp) },
  "update": {
    "expression": "SET watts = :w",
    "expressionValues": { ":w": <<VALUE>> }
  }
}"""

AFTER = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result.watts)"""

TYPED = "mutation D($l: ID!, $w: Int!) { dim(lamp: $l, watts: $w) }"
LOOSE = "mutation D($l: ID!, $w: Int!) { dimLoose(lamp: $l, watts: $w) }"


def _until_gone(fn, *absent):
    """Cleanup for ``fn``: the resource's not-found codes pass, every other failure raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


def _limit(ctx, want_s):
    """A wait of ``want_s`` trimmed to the check's remaining time, at least 10 s."""
    left = ctx.time_left()
    return want_s if left is None else max(10.0, min(want_s, left - 30.0))


def _ask(ctx, url, key, query, variables):
    """Send one GraphQL mutation with the API key; the JSON answer."""
    resp = requests.post(url, json={"query": query, "variables": variables},
                         headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify)
    assert resp.status_code == 200, f"GraphQL replied HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _watts(ddb, table, lamp):
    """The lamp's stored watts attribute, raw, by a strongly consistent read."""
    item = ddb.get_item(TableName=table, Key={"lamp": {"S": lamp}}, ConsistentRead=True).get("Item")
    return None if item is None else item.get("watts")


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL UpdateItem whose update expressionValues holds a bare number instead of a typed value
    is refused and leaves the stored attribute as it was; the typed value updates it.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-updateitem.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    label = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-upuv-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=label,
        KeySchema=[{"AttributeName": "lamp", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "lamp", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_until_gone(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    for lamp, watts in (("porch", "40"), ("hall", "25")):
        ddb.put_item(TableName=table, Item={"lamp": {"S": lamp}, "watts": {"N": watts}})

    role = ctx.unique_name("sim2real-xsvc-upuv-")
    role_arn = iam.create_role(
        RoleName=role, Tags=label,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_until_gone(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="lamp-updates", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:UpdateItem", "Resource": table_arn}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-upuv-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_until_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + _limit(ctx, 120)
    while (state := appsync.get_schema_creation_status(apiId=api_id)["status"]) not in ("SUCCESS", "FAILED"):
        assert time.monotonic() < deadline, f"schema creation still {state!r} at the deadline"
        time.sleep(1.0)
    assert state == "SUCCESS", f"schema creation ended {state!r}"

    appsync.create_data_source(apiId=api_id, name="lamps", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    values = (("dim", "$util.dynamodb.toDynamoDBJson($ctx.args.watts)"), ("dimLoose", "$ctx.args.watts"))
    for field, value in values:
        appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field, dataSourceName="lamps",
                                requestMappingTemplate=UPDATE.replace("<<VALUE>>", value),
                                responseMappingTemplate=AFTER)
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # Repeated only while the data source role's new grant is not yet usable by AppSync.
    deadline = time.monotonic() + _limit(ctx, 120)
    for attempt in range(10):
        body = _ask(ctx, url, key, TYPED, {"l": "porch", "w": 60})
        if not body.get("errors"):
            break
        assert time.monotonic() < deadline, f"the typed update still failed at the deadline: {body!r}"
        time.sleep(min(2.0 * 2 ** attempt, 15.0))
    assert not body.get("errors"), f"the typed update failed after 10 attempts: {body!r}"
    assert body["data"]["dim"] == 60, f"the typed update returned {body['data']!r}"
    assert _watts(ddb, table, "porch") == {"N": "60"}, (
        f"after the typed update porch holds {_watts(ddb, table, 'porch')!r}")

    body = _ask(ctx, url, key, LOOSE, {"l": "hall", "w": 75})
    errors = body.get("errors") or []
    assert len(errors) == 1, f"the untyped update must carry exactly one error: {body!r}"
    seen = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    expected = ("MappingTemplate",
                "Expected JSON object for attribute value '$[update][expressionValues][:w]' "
                "but got 'NUMBER' instead.", ["dimLoose"])
    assert seen == expected, f"the refusal was {seen!r}, expected {expected!r}"
    assert body["data"]["dimLoose"] is None, f"the refused update returned {body['data']['dimLoose']!r}"
    assert _watts(ddb, table, "hall") == {"N": "25"}, (
        f"the refused update changed hall to {_watts(ddb, table, 'hall')!r}")

    body = _ask(ctx, url, key, TYPED, {"l": "hall", "w": 75})
    assert not body.get("errors"), f"the typed update of the refused lamp was refused: {body!r}"
    assert _watts(ddb, table, "hall") == {"N": "75"}, (
        f"the typed update left hall at {_watts(ddb, table, 'hall')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""appsync-vtl-transact-write-operation-in-lower-camel-case-rejected-writes-nothing."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-transact-write-operation-in-lower-camel-case-rejected-writes-nothing"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """schema { query: Query mutation: Mutation }
type Query { alive: String }
type Mutation {
  pairUp(host: ID!, guest: ID!): [String]
  pairUpCamel(host: ID!, guest: ID!): [String]
}
"""

# {{table}} names the check's table; {{op}} is the request's top-level operation value.
TEMPLATE = """{
  "version": "2018-05-29",
  "operation": "{{op}}",
  "transactItems": [
    {
      "table": "{{table}}",
      "operation": "PutItem",
      "key": { "seat": $util.dynamodb.toDynamoDBJson($ctx.args.host) },
      "attributeValues": { "role": $util.dynamodb.toDynamoDBJson("host") }
    },
    {
      "table": "{{table}}",
      "operation": "PutItem",
      "key": { "seat": $util.dynamodb.toDynamoDBJson($ctx.args.guest) },
      "attributeValues": { "role": $util.dynamodb.toDynamoDBJson("guest") }
    }
  ]
}"""

REPLY = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
#set($seats = [])
#foreach($k in $ctx.result.keys)
  $util.qr($seats.add($k.seat))
#end
$util.toJson($seats)"""

EXACT = "mutation P($h: ID!, $g: ID!) { pairUp(host: $h, guest: $g) }"
CAMEL = "mutation P($h: ID!, $g: ID!) { pairUpCamel(host: $h, guest: $g) }"


def _gone_ok(fn, *absent):
    """A teardown running ``fn``; a code in ``absent`` means already deleted, anything else raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


def _window(ctx, want_s):
    """``want_s``, cut to what the check has left, with a 10 s floor."""
    left = ctx.time_left()
    return want_s if left is None else max(10.0, min(want_s, left - 30.0))


def _send(ctx, url, key, query, variables):
    """POST one GraphQL operation under the API key and decode the answer."""
    resp = requests.post(url, json={"query": query, "variables": variables},
                         headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify)
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _role_of(ddb, table, seat):
    """The stored role attribute of ``seat`` by a consistent read, or None when there is no item."""
    item = ddb.get_item(TableName=table, Key={"seat": {"S": seat}}, ConsistentRead=True).get("Item")
    return None if item is None else item["role"]["S"]


def _delete_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL TransactWriteItems request whose top-level operation reads transactWriteItems is refused
    and stores neither item, while the value TransactWriteItems stores both: the name is exact.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transact-write-items.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    label = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-twcc-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=label,
        KeySchema=[{"AttributeName": "seat", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "seat", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_gone_ok(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-twcc-")
    role_arn = iam.create_role(
        RoleName=role, Tags=label,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: _delete_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="seat-writes", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-twcc-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + _window(ctx, 120)
    while (state := appsync.get_schema_creation_status(apiId=api_id)["status"]) not in ("SUCCESS", "FAILED"):
        assert time.monotonic() < deadline, f"schema creation still {state!r} at the deadline"
        time.sleep(1.0)
    assert state == "SUCCESS", f"schema creation ended {state!r}"

    appsync.create_data_source(apiId=api_id, name="seats", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, op in (("pairUp", "TransactWriteItems"), ("pairUpCamel", "transactWriteItems")):
        appsync.create_resolver(
            apiId=api_id, typeName="Mutation", fieldName=field, dataSourceName="seats",
            requestMappingTemplate=TEMPLATE.replace("{{table}}", table).replace("{{op}}", op),
            responseMappingTemplate=REPLY)
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # Retried only while AppSync cannot yet use the freshly granted data source role.
    deadline = time.monotonic() + _window(ctx, 120)
    for attempt in range(10):
        body = _send(ctx, url, key, EXACT, {"h": "s-10", "g": "s-11"})
        if not body.get("errors"):
            break
        assert time.monotonic() < deadline, f"the exact-name request still failed at the deadline: {body!r}"
        time.sleep(min(2.0 * 2 ** attempt, 15.0))
    assert not body.get("errors"), f"the exact-name request failed after 10 attempts: {body!r}"
    assert body["data"]["pairUp"] == ["s-10", "s-11"], f"the exact-name request returned {body['data']!r}"
    held = (_role_of(ddb, table, "s-10"), _role_of(ddb, table, "s-11"))
    assert held == ("host", "guest"), f"after the exact-name request the table holds {held!r}"

    body = _send(ctx, url, key, CAMEL, {"h": "s-20", "g": "s-21"})
    errors = body.get("errors") or []
    assert len(errors) == 1, f"the lower-camel-case request must carry exactly one error: {body!r}"
    seen = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    expected = ("MappingTemplate", "Unsupported operation 'transactWriteItems'.", ["pairUpCamel"])
    assert seen == expected, f"the refusal was {seen!r}, expected {expected!r}"
    assert body["data"]["pairUpCamel"] is None, (
        f"the refused request still returned seats {body['data']['pairUpCamel']!r}")
    held = (_role_of(ddb, table, "s-20"), _role_of(ddb, table, "s-21"))
    assert held == (None, None), f"the refused request stored roles {held!r}"

    body = _send(ctx, url, key, EXACT, {"h": "s-20", "g": "s-21"})
    assert not body.get("errors"), f"the refused seats under the exact name were refused too: {body!r}"
    held = (_role_of(ddb, table, "s-20"), _role_of(ddb, table, "s-21"))
    assert held == ("host", "guest"), f"the exact name on the refused seats stored {held!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

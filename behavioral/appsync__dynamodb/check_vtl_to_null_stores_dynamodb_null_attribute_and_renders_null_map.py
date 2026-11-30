"""vtl-to-null-stores-dynamodb-null-attribute-and-renders-null-map."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-to-null-stores-dynamodb-null-attribute-and-renders-null-map"
GROUP = "type-conversion"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Card { pk: ID! note: String rendered: String }
type Query { noop: String }
type Mutation { blank(pk: ID!): Card }
schema { query: Query mutation: Mutation }
"""

BLANK_REQUEST = """#set($attrs = {})
$util.qr($attrs.put("note", $util.dynamodb.toNull()))
$util.qr($attrs.put("rendered", $util.dynamodb.toString($util.toJson($util.dynamodb.toNull()))))
{
  "version": "2018-05-29",
  "operation": "PutItem",
  "key": { "pk": $util.dynamodb.toDynamoDBJson($ctx.args.pk) },
  "attributeValues": $util.toJson($attrs)
}"""

BLANK_RESPONSE = """#if($ctx.error)
$util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)"""

BLANK = "mutation B($pk: ID!) { blank(pk: $pk) { pk note rendered } }"


def _time_left(ctx) -> float:
    """Seconds the runner leaves this check, unbounded when no runner budget applies."""
    left = ctx.time_left()
    return float("inf") if left is None else left


def _teardown(undo, *gone: str):
    """Run ``undo`` at cleanup; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(ctx, uri: str, key: str, query: str, variables: dict) -> dict:
    """POST one GraphQL operation with the API key and return the decoded body."""
    req = urllib.request.Request(
        ctx.endpoint_url(uri),
        data=json.dumps({"query": query, "variables": variables}).encode(),
        headers={"Content-Type": "application/json", "x-api-key": key},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return json.loads(exc.read())


def _first_success(ctx, uri: str, key: str, query: str, variables: dict) -> dict:
    """Send until the answer is no longer a service-role authorization error the new role causes."""
    body: dict = {}
    for attempt in range(10):
        body = _post(ctx, uri, key, query, variables)
        text = json.dumps(body.get("errors") or [])
        if "not authorized" not in text and "assume" not in text.lower():
            return body
        time.sleep(min(2 ** attempt, 8, max(1.0, _time_left(ctx) - 30)))
    return body


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.dynamodb.toNull() is the attribute value map {"NULL": null}: written through a PutItem
    template it stores a DynamoDB NULL attribute, and serialised it renders exactly that map.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/dynamodb-helpers-in-util-dynamodb.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-null-")
    created = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    role = ctx.unique_name("sim2real-xsvc-null-role-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                      "Principal": {"Service": "appsync.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["dynamodb:PutItem"],
                                                      "Resource": created["TableArn"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="put-only", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="put-only"),
                             "NoSuchEntity"))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-null-api-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 60))
    state = appsync.get_schema_creation_status(apiId=api_id)
    while state["status"] not in ("SUCCESS", "FAILED", "ACTIVE") and time.monotonic() < deadline:
        time.sleep(2)
        state = appsync.get_schema_creation_status(apiId=api_id)
    assert state["status"] in ("SUCCESS", "ACTIVE"), f"schema did not deploy: {state!r}"

    source = "cards_" + ctx.unique_name("t").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=source, type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"))
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="blank", dataSourceName=source,
                            requestMappingTemplate=BLANK_REQUEST, responseMappingTemplate=BLANK_RESPONSE)
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="blank"),
        "NotFoundException"))

    pk = ctx.unique_name("card-")
    body = _first_success(ctx, api["uris"]["GRAPHQL"], key, BLANK, {"pk": pk})
    assert not body.get("errors"), f"blank answered errors: {body!r}"
    returned = body["data"]["blank"]
    assert returned == {"pk": pk, "note": None, "rendered": '{"NULL":null}'}, (
        f"blank returned {returned!r}; expected note null and the helper rendered as {{\"NULL\":null}}"
    )

    stored = ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")
    assert stored == {"pk": {"S": pk}, "note": {"NULL": True}, "rendered": {"S": '{"NULL":null}'}}, (
        f"DynamoDB holds {stored!r}; expected note stored as a NULL attribute value"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

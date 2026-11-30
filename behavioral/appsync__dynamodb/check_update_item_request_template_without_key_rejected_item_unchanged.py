"""update-item-request-template-without-key-rejected-item-unchanged."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-request-template-without-key-rejected-item-unchanged"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
schema { query: Query mutation: Mutation }
type Badge { id: ID! colour: String }
type Query { badge(id: ID!): Badge }
type Mutation { recolour(id: ID!, colour: String!): Badge recolourKeyless(id: ID!, colour: String!): Badge }
"""

_UPDATE_BODY = (
    '"update": {"expression": "SET colour = :c", '
    '"expressionValues": {":c": $util.dynamodb.toDynamoDBJson($ctx.args.colour)}}'
)
_KEYED = (
    '{"version": "2018-05-29", "operation": "UpdateItem", '
    '"key": {"id": $util.dynamodb.toDynamoDBJson($ctx.args.id)}, ' + _UPDATE_BODY + "}"
)
# The keyed UpdateItem document above with only its key field taken out.
_KEYLESS = '{"version": "2018-05-29", "operation": "UpdateItem", ' + _UPDATE_BODY + "}"
_RETURN = "#if($ctx.error)$util.error($ctx.error.message, $ctx.error.type)#end$util.toJson($ctx.result)"

_DOC = "mutation R($id: ID!, $colour: String!) { %s(id: $id, colour: $colour) { id colour } }"


def _release(undo, *missing_codes):
    """Cleanup that calls ``undo``; it re-raises every error but the resource's not-found codes."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return go


def _poll(ctx, read, satisfied, what, cap_s=150.0):
    """Read every 2 s until ``satisfied`` holds; the window shrinks to the check's time left."""
    left = ctx.time_left()
    span = cap_s if left is None else max(2.0, min(cap_s, left - 10.0))
    end = time.monotonic() + span
    while True:
        got = read()
        if satisfied(got):
            return got
        if time.monotonic() >= end:
            raise AssertionError(f"{what} did not hold within {span:.0f}s; last read {got!r}")
        time.sleep(2)


def _ssl_for(ctx):
    verify = ctx.http_verify
    if verify is False:
        lax = ssl.create_default_context()
        lax.check_hostname = False
        lax.verify_mode = ssl.CERT_NONE
        return lax
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _mutate(ctx, url, key, field, variables):
    """POST the mutation of ``field`` with the API key header; return (status, decoded body)."""
    data = json.dumps({"query": _DOC % field, "variables": variables}).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"content-type": "application/json", "x-api-key": key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_for(ctx)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _unsettled(answer):
    """True while the freshly created role is not assumable or its policy is not yet effective."""
    return any(str(e.get("message", "")).startswith("Unable to assume role")
               or "is not authorized to perform" in str(e.get("message", ""))
               for e in answer[1].get("errors") or [])


def _stored(ddb, table, badge_id):
    return ddb.get_item(TableName=table, Key={"id": {"S": badge_id}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An UpdateItem request mapping template without its required key field fails the mutation
    with a MappingTemplate error and changes no item; the same template with key updates the item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-updateitem.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    role = ctx.unique_name("sim2real-xsvc-badge-")
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_release(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    table = ctx.unique_name("sim2real-xsvc-badges-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_release(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    for badge_id in ("b-1", "b-2"):
        ddb.put_item(TableName=table, Item={"id": {"S": badge_id}, "colour": {"S": "grey"}})

    iam.put_role_policy(RoleName=role, PolicyName="badge-update", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:UpdateItem"], "Resource": table_arn}]}))
    ctx.on_cleanup(_release(lambda: iam.delete_role_policy(RoleName=role, PolicyName="badge-update"),
                            "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-badge-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_release(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    schema = _poll(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                   lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert schema["status"] == "SUCCESS", f"schema creation ended {schema!r}"

    appsync.create_data_source(
        apiId=api_id, name="Badges", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    for field, template in (("recolour", _KEYED), ("recolourKeyless", _KEYLESS)):
        appsync.create_resolver(
            apiId=api_id, typeName="Mutation", fieldName=field, dataSourceName="Badges",
            requestMappingTemplate=template, responseMappingTemplate=_RETURN,
        )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    status, body = _poll(ctx, lambda: _mutate(ctx, url, key, "recolour", {"id": "b-1", "colour": "teal"}),
                         lambda r: not _unsettled(r), "the data source role taking effect")
    assert status == 200 and not body.get("errors"), f"the keyed update answered {status}: {body!r}"
    assert body["data"]["recolour"] == {"id": "b-1", "colour": "teal"}, f"keyed update: {body!r}"
    assert _stored(ddb, table, "b-1") == {"id": {"S": "b-1"}, "colour": {"S": "teal"}}, (
        f"after the keyed update DynamoDB holds {_stored(ddb, table, 'b-1')!r}"
    )

    status, body = _mutate(ctx, url, key, "recolourKeyless", {"id": "b-2", "colour": "amber"})
    assert status == 200, f"the GraphQL request itself answered {status}: {body!r}"
    assert body.get("data") == {"recolourKeyless": None}, (
        f"an UpdateItem template without key still produced data: {body.get('data')!r}"
    )
    errors = body.get("errors") or []
    assert len(errors) == 1, f"expected one field error, got {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    want = ("MappingTemplate", "UpdateItem requires a key to be provided.", ["recolourKeyless"])
    assert got == want, f"the field error (errorType, message, path) is {got!r}, want {want!r}"
    untouched = _stored(ddb, table, "b-2")
    assert untouched == {"id": {"S": "b-2"}, "colour": {"S": "grey"}}, (
        f"the refused update changed the item to {untouched!r}"
    )
    count = ddb.scan(TableName=table, Select="COUNT", ConsistentRead=True)["Count"]
    assert count == 2, f"the table holds {count} items after the refused update, want 2"

    appsync.update_resolver(
        apiId=api_id, typeName="Mutation", fieldName="recolourKeyless", dataSourceName="Badges",
        requestMappingTemplate=_KEYED, responseMappingTemplate=_RETURN,
    )
    status, body = _poll(ctx, lambda: _mutate(ctx, url, key, "recolourKeyless",
                                              {"id": "b-2", "colour": "amber"}),
                         lambda r: r[0] == 200 and not r[1].get("errors"),
                         "the repaired resolver serving the mutation")
    assert body["data"]["recolourKeyless"] == {"id": "b-2", "colour": "amber"}, f"repaired: {body!r}"
    repaired = _stored(ddb, table, "b-2")
    assert repaired == {"id": {"S": "b-2"}, "colour": {"S": "amber"}}, (
        f"with key restored DynamoDB holds {repaired!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

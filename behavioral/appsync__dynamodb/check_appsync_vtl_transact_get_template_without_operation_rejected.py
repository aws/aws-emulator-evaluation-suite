"""appsync-vtl-transact-get-template-without-operation-rejected."""
from __future__ import annotations

import json
import time
from typing import Any

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-transact-get-template-without-operation-rejected"
GROUP = "resolver-request-validation"
SERVICES = ["appsync", "dynamodb"]

TYPES = """
type Query {
  ticketsTagged(codes: [String!]!): AWSJSON
  ticketsBare(codes: [String!]!): AWSJSON
}
schema { query: Query }
"""

REQUEST_VTL = """{
  "version": "2018-05-29",
  %(operation)s
  "transactItems": [
    #foreach($code in $ctx.args.codes)
    { "table": "%(table)s", "key": { "code": $util.dynamodb.toDynamoDBJson($code) } }#if($foreach.hasNext),#end
    #end
  ]
}"""

RESPONSE_VTL = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result.items)"""


def _teardown(undo, *gone: str):
    """Cleanup wrapper: returns on the named not-found codes, raises any other failure."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _gone_table(ddb, name: str) -> None:
    """Delete the table, then wait until it is not found."""
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _gone_role(iam, name: str) -> None:
    """Delete the inline policy, then the role itself."""
    _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="tickets-get"),
              "NoSuchEntity")()
    iam.delete_role(RoleName=name)


def _graphql(ctx, url: str, api_key: str, field: str, codes: list) -> dict:
    """One API-key-authorized GraphQL request for ``field``; the decoded response body."""
    target, headers = ctx.endpoint_route(url)
    body = {"query": "query($c: [String!]!) { %s(codes: $c) }" % field, "variables": {"c": codes}}
    resp = requests.post(target, json=body, verify=ctx.http_verify, timeout=30,
                         headers={"x-api-key": api_key, **headers})
    assert resp.status_code == 200, f"the endpoint answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:endpoint")
def run(ctx: Any) -> None:
    """A VTL TransactGetItems request template that omits "operation" is refused with no items
    read, while the same template carrying "operation": "TransactGetItems" returns both items.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-transact-get-items.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-tgvtl-")
    role = ctx.unique_name("sim2real-xsvc-tgvtl-")[:64]

    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     AttributeDefinitions=[{"AttributeName": "code", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "code", "KeyType": "HASH"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _gone_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    seeded = {"T-100": "open", "T-200": "closed"}
    for code, state in seeded.items():
        ddb.put_item(TableName=table, Item={"code": {"S": code}, "state": {"S": state}})

    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"Service": "appsync.amazonaws.com"}}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _gone_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="tickets-get", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn}]}))

    created = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-tgvtl-"),
                                         authenticationType="API_KEY", tags={"sim2real": CHECK})
    api_id = created["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=TYPES.encode())
    limit = time.monotonic() + 90
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)["status"]
        if state in ("SUCCESS", "FAILED") or time.monotonic() > limit:
            break
        time.sleep(2)
    assert state == "SUCCESS", f"the schema ended {state!r}"
    appsync.create_data_source(apiId=api_id, name="tickets", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    variants = {"ticketsTagged": '"operation": "TransactGetItems",', "ticketsBare": ""}
    for field, operation in variants.items():
        appsync.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                                dataSourceName="tickets", kind="UNIT",
                                requestMappingTemplate=REQUEST_VTL % {"operation": operation,
                                                                      "table": table},
                                responseMappingTemplate=RESPONSE_VTL)
    url = created["graphqlApi"]["uris"]["GRAPHQL"]
    codes = ["T-200", "T-100"]
    expected_items = [{"code": "T-200", "state": "closed"}, {"code": "T-100", "state": "open"}]

    tagged: dict = {}
    for attempt in range(8):  # bounded wait for the new role to be assumable by AppSync
        tagged = _graphql(ctx, url, api_key, "ticketsTagged", codes)
        if not tagged.get("errors"):
            break
        time.sleep(min(2 ** attempt, 10))
    assert not tagged.get("errors"), f"the template with its operation kept failing: {tagged!r}"
    assert json.loads(tagged["data"]["ticketsTagged"]) == expected_items, (
        f"the template with its operation read {tagged['data']!r}")

    bare = _graphql(ctx, url, api_key, "ticketsBare", codes)
    assert bare.get("data") == {"ticketsBare": None}, (
        f"the template without an operation returned {bare.get('data')!r}")
    errors = bare.get("errors") or []
    assert len(errors) == 1, f"expected a single error, got {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    want = ("MappingTemplate", "Value for field '$[operation]' not found.", ["ticketsBare"])
    assert got == want, f"the template without an operation was refused as {got!r}, not {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

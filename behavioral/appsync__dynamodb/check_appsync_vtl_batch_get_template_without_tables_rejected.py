"""appsync-vtl-batch-get-template-without-tables-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-batch-get-template-without-tables-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """schema { query: Query }
type Row { pk: ID! colour: String }
type Query { lookup(pk: ID!): [Row] lookupUntabled(pk: ID!): [Row] }
"""

# @@T@@ stands for the check's table name.
WITH_TABLES = """{
  "version": "2018-05-29",
  "operation": "BatchGetItem",
  "tables": {
    "@@T@@": {
      "keys": [ { "pk": $util.dynamodb.toDynamoDBJson($ctx.args.pk) } ],
      "consistentRead": true
    }
  }
}"""

WITHOUT_TABLES = """{
  "version": "2018-05-29",
  "operation": "BatchGetItem"
}"""

RESPONSE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result.data["@@T@@"])"""

QUERY = "query Q($pk: ID!) { lookup(pk: $pk) { pk colour } }"
QUERY_UNTABLED = "query Q($pk: ID!) { lookupUntabled(pk: $pk) { pk colour } }"


def _ignoring(undo, *gone):
    """A teardown that treats only the resource's own not-found codes as already deleted."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _cap(ctx, want_s):
    """A wait bound that never outlasts the check's remaining budget, with a 10 s floor."""
    left = ctx.time_left()
    return want_s if left is None else max(10.0, min(want_s, left - 30.0))


def _post(url, key, query, variables, verify):
    resp = requests.post(url, json={"query": query, "variables": variables},
                         headers={"x-api-key": key}, timeout=30, verify=verify)
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL BatchGetItem request that names no tables is refused and returns no rows, while the
    same resolver naming its table and key returns the stored item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-batch-get-item.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-bgnt-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=tag_list,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_ignoring(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    ddb.put_item(TableName=table, Item={"pk": {"S": "lamp"}, "colour": {"S": "amber"}})

    role = ctx.unique_name("sim2real-xsvc-bgnt-")
    role_arn = iam.create_role(
        RoleName=role, Tags=tag_list,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignoring(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-table", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:BatchGetItem", "Resource": table_arn}]}))

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-bgnt-"),
                                 authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_ignoring(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    end = time.monotonic() + _cap(ctx, 120)
    while (status := gql.get_schema_creation_status(apiId=api_id)["status"]) not in ("SUCCESS", "FAILED"):
        assert time.monotonic() < end, f"schema creation still {status!r} at the deadline"
        time.sleep(1.0)
    assert status == "SUCCESS", f"schema creation ended {status!r}"

    gql.create_data_source(apiId=api_id, name="rows", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    response = RESPONSE.replace("@@T@@", table)
    for field, request in (("lookup", WITH_TABLES), ("lookupUntabled", WITHOUT_TABLES)):
        gql.create_resolver(apiId=api_id, typeName="Query", fieldName=field, dataSourceName="rows",
                            requestMappingTemplate=request.replace("@@T@@", table),
                            responseMappingTemplate=response)
    key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # The data source role's grant reaches AppSync only once IAM has propagated it.
    end = time.monotonic() + _cap(ctx, 120)
    for attempt in range(10):
        body = _post(url, key, QUERY, {"pk": "lamp"}, ctx.http_verify)
        if not body.get("errors"):
            break
        assert time.monotonic() < end, f"the control query still failed at the deadline: {body!r}"
        time.sleep(min(2.0 * 2 ** attempt, 15.0))
    assert not body.get("errors"), f"the control query failed after 10 attempts: {body!r}"
    assert body["data"]["lookup"] == [{"pk": "lamp", "colour": "amber"}], (
        f"BatchGetItem naming the table returned {body['data']['lookup']!r}")

    body = _post(url, key, QUERY_UNTABLED, {"pk": "lamp"}, ctx.http_verify)
    errors = body.get("errors") or []
    assert len(errors) == 1, f"a request naming no tables must carry exactly one error: {body!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    want = ("MappingTemplate", "BatchGetItem requires DynamoDB tables to be provided.",
            ["lookupUntabled"])
    assert got == want, f"the refusal was {got!r}, expected {want!r}"
    assert body["data"]["lookupUntabled"] is None, (
        f"the refused request still returned rows: {body['data']['lookupUntabled']!r}")

    body = _post(url, key, QUERY, {"pk": "lamp"}, ctx.http_verify)
    assert not body.get("errors") and body["data"]["lookup"] == [{"pk": "lamp", "colour": "amber"}], (
        f"after the refusal the table-naming request returned {body!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

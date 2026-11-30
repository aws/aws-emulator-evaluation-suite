"""appsync-vtl-batch-delete-repeated-key-rejected-and-deletes-nothing."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-batch-delete-repeated-key-rejected-and-deletes-nothing"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """schema { query: Query mutation: Mutation }
type Key { pk: ID! }
type Query { ping: String }
type Mutation { evict(pks: [ID!]!): [Key] }
"""

# @@T@@ stands for the check's table name; each argument becomes one key, repeats included.
EVICT = """#set($keys = [])
#foreach($pk in $ctx.args.pks)
  $util.qr($keys.add({ "pk": $util.dynamodb.toDynamoDB($pk) }))
#end
{
  "version": "2018-05-29",
  "operation": "BatchDeleteItem",
  "tables": { "@@T@@": $util.toJson($keys) }
}"""

RESPONSE = """#if($ctx.error)
  $util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result.data["@@T@@"])"""

MUTATION = "mutation M($pks: [ID!]!) { evict(pks: $pks) { pk } }"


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


def _post(url, key, pks, verify):
    resp = requests.post(url, json={"query": MUTATION, "variables": {"pks": pks}},
                         headers={"x-api-key": key}, timeout=30, verify=verify)
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _kept(ddb, table, pks):
    """The keys among ``pks`` a strongly consistent GetItem still finds."""
    return {pk for pk in pks
            if "Item" in ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True)}


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL BatchDeleteItem naming one key twice breaks the BatchWriteItem rule against repeated
    keys: it is refused and deletes nothing, while the distinct keys delete both items.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-batch-delete-item.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_BatchWriteItem.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-bdrk-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=tag_list,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_ignoring(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    for pk in ("crate", "barrel", "spare"):
        ddb.put_item(TableName=table, Item={"pk": {"S": pk}})

    role = ctx.unique_name("sim2real-xsvc-bdrk-")
    role_arn = iam.create_role(
        RoleName=role, Tags=tag_list,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignoring(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="batch-write", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:BatchWriteItem", "Resource": table_arn}]}))

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-bdrk-"),
                                 authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_ignoring(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    end = time.monotonic() + _cap(ctx, 120)
    while (status := gql.get_schema_creation_status(apiId=api_id)["status"]) not in ("SUCCESS", "FAILED"):
        assert time.monotonic() < end, f"schema creation still {status!r} at the deadline"
        time.sleep(1.0)
    assert status == "SUCCESS", f"schema creation ended {status!r}"

    gql.create_data_source(apiId=api_id, name="bins", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    gql.create_resolver(apiId=api_id, typeName="Mutation", fieldName="evict", dataSourceName="bins",
                        requestMappingTemplate=EVICT.replace("@@T@@", table),
                        responseMappingTemplate=RESPONSE.replace("@@T@@", table))
    key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # A one-key batch on an absent key deletes nothing; it answers cleanly once the role has
    # propagated to AppSync.
    end = time.monotonic() + _cap(ctx, 120)
    for attempt in range(10):
        body = _post(url, key, ["nothing-here"], ctx.http_verify)
        if not body.get("errors"):
            break
        assert time.monotonic() < end, f"the warm-up batch still failed at the deadline: {body!r}"
        time.sleep(min(2.0 * 2 ** attempt, 15.0))
    assert not body.get("errors"), f"the warm-up batch failed after 10 attempts: {body!r}"

    body = _post(url, key, ["crate", "barrel", "crate"], ctx.http_verify)
    errors = body.get("errors") or []
    assert len(errors) == 1, f"a batch repeating a key must carry exactly one error: {body!r}"
    # The message ends with DynamoDB's request id, which differs on every call.
    fixed, sep, _ = (errors[0].get("message") or "").partition(", Request ID: ")
    got = (errors[0].get("errorType"), fixed, bool(sep), errors[0].get("path"))
    want = ("DynamoDB:DynamoDbException",
            "Provided list of item keys contains duplicates (Service: DynamoDb, Status Code: 400",
            True, ["evict"])
    assert got == want, f"the refusal was {got!r}, expected {want!r}"
    assert body["data"]["evict"] is None, f"the refused batch still returned keys: {body['data']['evict']!r}"
    left = _kept(ddb, table, ["crate", "barrel", "spare"])
    assert left == {"crate", "barrel", "spare"}, f"the refused batch left only {sorted(left)!r}"

    body = _post(url, key, ["crate", "barrel"], ctx.http_verify)
    assert not body.get("errors"), f"the batch of distinct keys failed: {body!r}"
    assert body["data"]["evict"] == [{"pk": "crate"}, {"pk": "barrel"}], (
        f"the batch of distinct keys returned {body['data']['evict']!r}")
    left = _kept(ddb, table, ["crate", "barrel", "spare"])
    assert left == {"spare"}, f"after the distinct-key batch the table holds {sorted(left)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""to-string-set-duplicate-members-rejected-by-dynamodb."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "to-string-set-duplicate-members-rejected-by-dynamodb"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Badge { id: ID! labels: [String] }
type Query { ping: String }
type Mutation { saveLabels(id: ID!, labels: [String!]!): Badge }
schema { query: Query mutation: Mutation }
"""

SAVE_LABELS = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ id: ctx.args.id }),
    attributeValues: { labels: util.dynamodb.toStringSet(ctx.args.labels) },
  };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

SAVE = "mutation S($id: ID!, $l: [String!]!) { saveLabels(id: $id, labels: $l) { id labels } }"
RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what, budget_s=150.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _settle(call, ok, what, streak=4, budget_s=240.0):
    """Call until ``ok`` holds ``streak`` times in a row: a new role is assumed unevenly at first."""
    deadline = time.monotonic() + budget_s
    run_of = 0
    while True:
        value = call()
        run_of = run_of + 1 if ok(value) else 0
        if run_of >= streak:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not succeed {streak} times running; last {value!r}")
        time.sleep(1)


def _graphql(ctx, url, api_key, query, variables):
    """POST one GraphQL request authorised by the API key; returns the decoded JSON body."""
    req = urllib.request.Request(
        url, data=json.dumps({"query": query, "variables": variables}).encode(), method="POST",
        headers={"Content-Type": "application/json", "x-api-key": api_key},
    )
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        return {"httpStatus": exc.code, "raw": exc.read().decode("utf-8", "replace")}


def _item(ddb, table, item_id):
    return ddb.get_item(TableName=table, Key={"id": {"S": item_id}},
                        ConsistentRead=True).get("Item")


@tags("dp:endpoint", "axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """util.dynamodb.toStringSet sends a DynamoDB string set, so a list with a repeated member is
    refused by DynamoDB and nothing is written, while distinct members land as an SS attribute.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/dynamodb-helpers-in-util-dynamodb-js.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-ssdup-")
    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
                     AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    table_arn = _wait_for(lambda: ddb.describe_table(TableName=table)["Table"],
                          lambda t: t["TableStatus"] == "ACTIVE", "table ACTIVE")["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-ssdup-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def drop_role():
        iam.delete_role_policy(RoleName=role, PolicyName="write")
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_teardown(drop_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="write", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:PutItem"], "Resource": table_arn}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-ssdup-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    status = _wait_for(lambda: appsync.get_schema_creation_status(apiId=api_id),
                       lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.create_data_source(apiId=api_id, name="badges", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="saveLabels",
                            dataSourceName="badges", runtime=RUNTIME, code=SAVE_LABELS)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # Positive control, repeated only until the new role's grant is in effect everywhere.
    control = _settle(
        lambda: _graphql(ctx, url, api_key, SAVE, {"id": "control", "l": ["red", "blue"]}),
        lambda r: (r.get("data") or {}).get("saveLabels") is not None, "control write")
    assert sorted(control["data"]["saveLabels"]["labels"]) == ["blue", "red"], (
        f"control write returned {control!r}"
    )
    stored = _item(ddb, table, "control")
    labels = (stored or {}).get("labels", {})
    assert set(stored or {}) == {"id", "labels"} and sorted(labels.get("SS", [])) == ["blue", "red"], (
        f"the control item is {stored!r}, expected labels as a string set of blue and red"
    )

    refused = _graphql(ctx, url, api_key, SAVE, {"id": "twice", "l": ["red", "red"]})
    errors = refused.get("errors") or []
    assert refused.get("data") == {"saveLabels": None} and len(errors) == 1, (
        f"a string set with a repeated member was not refused: {refused!r}"
    )
    # The request id DynamoDB minted differs per call; every other character is fixed.
    message = re.sub(r"Request ID: [A-Z0-9]+\)", "Request ID: <id>)",
                     errors[0].get("message") or "")
    got = (errors[0].get("errorType"), message)
    assert got == ("DynamoDB:DynamoDbException", (
        '1 validation error detected: One or more parameter values were invalid: '
        'Input collection ["red", "red"] contains duplicates. '
        '(Service: DynamoDb, Status Code: 400, Request ID: <id>) (SDK Attempt Count: 1)'
    )), f"refusal was {got!r}"
    assert _item(ddb, table, "twice") is None, "the refused write still created the item"

    fixed = _graphql(ctx, url, api_key, SAVE, {"id": "twice", "l": ["red", "green"]})
    assert not fixed.get("errors"), f"the same write with distinct members failed: {fixed!r}"
    again = _item(ddb, table, "twice")
    assert again is not None and sorted(again["labels"].get("SS", [])) == ["green", "red"], (
        f"after the distinct write the item is {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

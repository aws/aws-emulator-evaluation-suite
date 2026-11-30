"""appsync-update-resolver-prepend-onto-non-list-attribute-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-update-resolver-prepend-onto-non-list-attribute-rejected"
GROUP = "update-operations-rejected"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Mutation {
  pushFront(id: String!, steps: [String!]!): AWSJSON
}
type Query { ping: String }
schema { query: Query mutation: Mutation }
"""

RESOLVER = """import * as ddb from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  return ddb.update({
    key: { id: ctx.args.id },
    update: { history: ddb.operations.prepend(ctx.args.steps) },
  });
}
export function response(ctx) {
  const failure = ctx.error ? { type: ctx.error.type, message: ctx.error.message } : null;
  return { outcome: ctx.result === undefined ? null : ctx.result, failure };
}
"""

MUTATION = "mutation M($id: String!, $s: [String!]!) { pushFront(id: $id, steps: $s) }"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _graphql(ctx, url: str, document: str, variables: dict) -> dict:
    """POST a SigV4-signed GraphQL document to the API's published endpoint; return the body."""
    target, extra = ctx.endpoint_route(url)
    body = json.dumps({"query": document, "variables": variables})
    creds = ctx.client("appsync")._request_signer._credentials.get_frozen_credentials()
    signed = AWSRequest(method="POST", url=target, data=body,
                        headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(signed)
    resp = requests.post(target, data=body, headers={**dict(signed.headers), **extra},
                         verify=ctx.http_verify, timeout=30)
    assert resp.status_code == 200, f"GraphQL POST answered HTTP {resp.status_code}: {resp.text[:400]!r}"
    return resp.json()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A prepend onto an attribute that holds a string, not a list, is refused with DynamoDB's
    data-type error and leaves the item untouched; once the attribute is a list it succeeds.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    asy = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-prepx-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-prepx-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "appsync.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def remove_role() -> None:
        try:
            iam.delete_role_policy(RoleName=role, PolicyName="update-items")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_teardown(remove_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="update-items", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:UpdateItem"],
            "Resource": f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{table}",
        }],
    }))

    api = asy.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-prepx-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: asy.delete_graphql_api(apiId=api_id), "NotFoundException"))
    asy.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + min(120.0, ctx.time_left() or 120.0)
    while True:
        status = asy.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"
    asy.create_data_source(
        apiId=api_id, name="journal", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    asy.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="pushFront", kind="UNIT",
        dataSourceName="journal", runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=RESOLVER,
    )

    ddb.put_item(TableName=table, Item={
        "id": {"S": "route-1"}, "history": {"L": [{"S": "planned"}]},
    })
    ddb.put_item(TableName=table, Item={
        "id": {"S": "route-2"}, "history": {"S": "draft"},
    })
    url = api["uris"]["GRAPHQL"]

    # The control retries while AppSync cannot yet assume the new role.
    for attempt in range(8):
        reply = _graphql(ctx, url, MUTATION, {"id": "route-1", "s": ["proposed"]})
        assert "errors" not in reply, f"the GraphQL response carried errors: {reply['errors']!r}"
        control = json.loads(reply["data"]["pushFront"])
        if control["failure"] is None:
            break
        time.sleep(min(2 ** attempt, 10))
    assert control["failure"] is None, f"the prepend onto a list kept failing: {control['failure']!r}"
    assert control["outcome"]["history"] == ["proposed", "planned"], (
        f"the control update returned history {control['outcome']['history']!r}"
    )

    reply = _graphql(ctx, url, MUTATION, {"id": "route-2", "s": ["proposed"]})
    assert "errors" not in reply, f"the GraphQL response carried errors: {reply['errors']!r}"
    refused = json.loads(reply["data"]["pushFront"])
    assert refused["outcome"] is None, f"the refused update still returned {refused['outcome']!r}"
    failure = refused["failure"]
    assert failure is not None, "a prepend onto a string attribute was accepted"
    assert failure["type"] == "DynamoDB:DynamoDbException", f"error type was {failure['type']!r}"
    # The message ends with a per-request service suffix; DynamoDB's own message precedes it.
    reason = failure["message"].partition(" (Service: ")[0]
    assert reason == "An operand in the update expression has an incorrect data type", (
        f"the refusal said {failure['message']!r}"
    )
    untouched = ddb.get_item(TableName=table, Key={"id": {"S": "route-2"}}, ConsistentRead=True)["Item"]
    assert untouched["history"] == {"S": "draft"}, (
        f"the refused update changed the attribute to {untouched['history']!r}"
    )

    ddb.put_item(TableName=table, Item={
        "id": {"S": "route-2"}, "history": {"L": [{"S": "draft"}]},
    })
    reply = _graphql(ctx, url, MUTATION, {"id": "route-2", "s": ["proposed"]})
    restored = json.loads(reply["data"]["pushFront"])
    assert restored["failure"] is None, f"the same prepend onto a list failed: {restored['failure']!r}"
    stored = ddb.get_item(TableName=table, Key={"id": {"S": "route-2"}}, ConsistentRead=True)["Item"]
    assert stored["history"] == {"L": [{"S": "proposed"}, {"S": "draft"}]}, (
        f"after the attribute became a list the table holds {stored['history']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

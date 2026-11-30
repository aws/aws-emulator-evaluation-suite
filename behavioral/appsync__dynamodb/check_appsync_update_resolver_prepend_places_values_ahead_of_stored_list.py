"""appsync-update-resolver-prepend-places-values-ahead-of-stored-list."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-update-resolver-prepend-places-values-ahead-of-stored-list"
GROUP = "update-operations"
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """The prepend update operation writes the new values in front of the stored list, in the
    order given, and a second prepend stacks ahead of the first.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    asy = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-prep-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-prep-role-")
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
        name=ctx.unique_name("sim2real-xsvc-prep-"), authenticationType="AWS_IAM",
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
        "id": {"S": "trip-3"},
        "history": {"L": [{"S": "boarded"}, {"S": "arrived"}]},
    })
    url = api["uris"]["GRAPHQL"]

    # The first write retries while AppSync cannot yet assume the new role.
    for attempt in range(8):
        reply = _graphql(ctx, url, MUTATION, {"id": "trip-3", "s": ["booked", "paid"]})
        assert "errors" not in reply, f"the GraphQL response carried errors: {reply['errors']!r}"
        first = json.loads(reply["data"]["pushFront"])
        if first["failure"] is None:
            break
        time.sleep(min(2 ** attempt, 10))
    assert first["failure"] is None, f"the prepend update kept failing: {first['failure']!r}"
    assert first["outcome"]["history"] == ["booked", "paid", "boarded", "arrived"], (
        f"the update returned history {first['outcome']['history']!r}"
    )

    reply = _graphql(ctx, url, MUTATION, {"id": "trip-3", "s": ["searched"]})
    second = json.loads(reply["data"]["pushFront"])
    assert second["failure"] is None, f"the second prepend failed: {second['failure']!r}"

    stored = ddb.get_item(TableName=table, Key={"id": {"S": "trip-3"}}, ConsistentRead=True)["Item"]
    assert stored["history"] == {"L": [
        {"S": "searched"}, {"S": "booked"}, {"S": "paid"}, {"S": "boarded"}, {"S": "arrived"},
    ]}, f"the table holds history {stored['history']!r} after two prepends"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

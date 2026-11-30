"""appsync-to-binary-set-resolver-stores-decoded-bytes-as-binary-set."""
from __future__ import annotations

import base64
import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-to-binary-set-resolver-stores-decoded-bytes-as-binary-set"
GROUP = "type-mapping"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Mutation {
  storeDigests(id: String!, digests: [String!]!): AWSJSON
}
type Query { ping: String }
schema { query: Query mutation: Mutation }
"""

RESOLVER = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ id: ctx.args.id }),
    attributeValues: { digests: util.dynamodb.toBinarySet(ctx.args.digests) },
  };
}
export function response(ctx) {
  const failure = ctx.error ? { type: ctx.error.type, message: ctx.error.message } : null;
  return { outcome: ctx.result === undefined ? null : ctx.result, failure };
}
"""

#: Raw byte strings chosen to include a zero byte, high bytes and base64 padding.
BLOBS = [b"\x00\x01\x02", b"\xff\xfe", b"parcel-label-v2"]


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """util.dynamodb.toBinarySet turns base64 strings into a DynamoDB binary set: the table stores
    the decoded bytes under type BS, and the resolver hands the set back as base64 strings.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/dynamodb-helpers-in-util-dynamodb-js.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    asy = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-bset-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-bset-role-")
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
            iam.delete_role_policy(RoleName=role, PolicyName="write-items")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_teardown(remove_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="write-items", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:PutItem"],
            "Resource": f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{table}",
        }],
    }))

    api = asy.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-bset-"), authenticationType="AWS_IAM",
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
        apiId=api_id, name="vault", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    asy.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="storeDigests", kind="UNIT",
        dataSourceName="vault", runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=RESOLVER,
    )

    encoded = [base64.b64encode(blob).decode() for blob in BLOBS]
    document = "mutation M($id: String!, $d: [String!]!) { storeDigests(id: $id, digests: $d) }"
    # The first write retries while AppSync cannot yet assume the new role.
    for attempt in range(8):
        reply = _graphql(ctx, api["uris"]["GRAPHQL"], document, {"id": "doc-5", "d": encoded})
        assert "errors" not in reply, f"the GraphQL response carried errors: {reply['errors']!r}"
        value = json.loads(reply["data"]["storeDigests"])
        if value["failure"] is None:
            break
        time.sleep(min(2 ** attempt, 10))
    assert value["failure"] is None, f"the toBinarySet write kept failing: {value['failure']!r}"
    returned = value["outcome"]["digests"]
    assert sorted(returned) == sorted(encoded), (
        f"the resolver handed back the set as {sorted(returned)!r}, expected {sorted(encoded)!r}"
    )

    stored = ddb.get_item(TableName=table, Key={"id": {"S": "doc-5"}}, ConsistentRead=True)["Item"]
    assert set(stored["digests"]) == {"BS"}, (
        f"the attribute was stored with type {sorted(stored['digests'])!r}, expected BS"
    )
    assert sorted(stored["digests"]["BS"]) == sorted(BLOBS), (
        f"the binary set holds {sorted(stored['digests']['BS'])!r}, expected the decoded bytes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

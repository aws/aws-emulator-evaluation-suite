"""appsync-batch-get-on-table-outside-role-policy-denied-as-unprocessed-keys."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-batch-get-on-table-outside-role-policy-denied-as-unprocessed-keys"
GROUP = "batch-operations-denied"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query {
  lookup(table: String!, code: String!): AWSJSON
}
schema { query: Query }
"""

RESOLVER = """import * as ddb from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  const tables = {};
  tables[ctx.args.table] = { keys: [{ code: ctx.args.code }], consistentRead: true };
  return ddb.batchGet({ tables });
}
export function response(ctx) {
  const failure = ctx.error ? { type: ctx.error.type, message: ctx.error.message } : null;
  return { outcome: ctx.result === undefined ? null : ctx.result, failure };
}
"""

DOCUMENT = "query Q($t: String!, $c: String!) { lookup(table: $t, code: $c) }"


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


def _code_table(ctx, ddb, prefix: str) -> str:
    """An on-demand table keyed by the string attribute ``code``."""
    name = ctx.unique_name(prefix)
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "code", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "code", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    return name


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


def _lookup(ctx, url: str, table: str, code: str) -> dict:
    reply = _graphql(ctx, url, DOCUMENT, {"t": table, "c": code})
    assert "errors" not in reply, f"the GraphQL response carried errors: {reply['errors']!r}"
    return json.loads(reply["data"]["lookup"])


def _until_served(ctx, url: str, table: str, code: str) -> dict:
    """Repeat the lookup, backing off, until the role's policy has propagated and it is served."""
    for attempt in range(8):
        value = _lookup(ctx, url, table, code)
        if value["failure"] is None:
            return value
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"the batchGet resolver kept failing: {value['failure']!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A batchGet on a table the data source role may not read fails with the key handed back
    under unprocessedKeys and a null slot; granting the role that table serves the same request.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/tutorial-dynamodb-batch.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    asy = ctx.client("appsync")

    granted = _code_table(ctx, ddb, "sim2real-xsvc-bdeny-ok-")
    withheld = _code_table(ctx, ddb, "sim2real-xsvc-bdeny-no-")
    for name in (granted, withheld):
        ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    def policy(tables: list[str]) -> str:
        return json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow", "Action": ["dynamodb:BatchGetItem"],
                "Resource": [f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{t}" for t in tables],
            }],
        })

    role = ctx.unique_name("sim2real-xsvc-bdeny-role-")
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
            iam.delete_role_policy(RoleName=role, PolicyName="batch-read")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_teardown(remove_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="batch-read", PolicyDocument=policy([granted]))

    api = asy.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-bdeny-"), authenticationType="AWS_IAM",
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
        apiId=api_id, name="codes", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": granted, "awsRegion": ctx.region},
    )
    asy.create_resolver(
        apiId=api_id, typeName="Query", fieldName="lookup", kind="UNIT", dataSourceName="codes",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=RESOLVER,
    )

    for table in (granted, withheld):
        ddb.put_item(TableName=table, Item={"code": {"S": "PX-40"}, "label": {"S": "pallet"}})
    url = api["uris"]["GRAPHQL"]

    control = _until_served(ctx, url, granted, "PX-40")["outcome"]
    assert control["data"] == {granted: [{"code": "PX-40", "label": "pallet"}]}, (
        f"the granted table answered {control['data'][granted]!r}"
    )

    denied = _lookup(ctx, url, withheld, "PX-40")
    failure = denied["failure"]
    assert failure is not None, "a batchGet on a table outside the role's policy was served"
    assert failure["type"] == "DynamoDB:DynamoDbException", f"error type was {failure['type']!r}"
    assert denied["outcome"]["data"] == {withheld: [None]}, (
        f"the withheld table's slots came back as {list(denied['outcome']['data'].values())!r}"
    )
    assert denied["outcome"]["unprocessedKeys"] == {withheld: [{"code": "PX-40"}]}, (
        f"the denied key was handed back as {list(denied['outcome']['unprocessedKeys'].values())!r}"
    )
    present = ddb.get_item(TableName=withheld, Key={"code": {"S": "PX-40"}}, ConsistentRead=True)
    assert present.get("Item", {}).get("label") == {"S": "pallet"}, (
        f"the item the resolver could not read is not stored: {present.get('Item')!r}"
    )

    iam.put_role_policy(RoleName=role, PolicyName="batch-read",
                        PolicyDocument=policy([granted, withheld]))
    served = _until_served(ctx, url, withheld, "PX-40")["outcome"]
    assert served["data"] == {withheld: [{"code": "PX-40", "label": "pallet"}]}, (
        f"after the grant the same request answered {list(served['data'].values())!r}"
    )
    assert served["unprocessedKeys"] == {withheld: []}, (
        f"after the grant keys were still unprocessed: {list(served['unprocessedKeys'].values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

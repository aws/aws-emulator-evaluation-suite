"""appsync-js-batch-put-26-items-split-over-two-tables-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from typing import Any

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-batch-put-26-items-split-over-two-tables-rejected"
GROUP = "js-dynamodb-batch"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Query { health: String }
type Mutation { stock(batch: String!, westSlots: [String!]!, eastSlots: [String!]!): Int }
schema { query: Query mutation: Mutation }
"""

# One batchPut writes the westSlots rows to the first table and the eastSlots rows to the second.
HANDLER = """import { util } from '@aws-appsync/utils';
import { batchPut } from '@aws-appsync/utils/dynamodb';

const WEST = '%WEST%';
const EAST = '%EAST%';

function rows(batch, slots) {
  return slots.map((slot) => ({ batch: batch, slot: slot }));
}

export function request(ctx) {
  const tables = {};
  tables[WEST] = rows(ctx.args.batch, ctx.args.westSlots);
  tables[EAST] = rows(ctx.args.batch, ctx.args.eastSlots);
  return batchPut({ tables: tables });
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.data[WEST].length + ctx.result.data[EAST].length;
}
"""

STOCK = (
    "mutation Stock($b: String!, $w: [String!]!, $e: [String!]!) "
    "{ stock(batch: $b, westSlots: $w, eastSlots: $e) }"
)

TOO_MANY = "Too many items requested for the BatchWriteItem call (Service: DynamoDb, Status Code: 400"


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx: Any) -> None:
    """A JS batchPut over two tables obeys BatchWriteItem's 25-item cap on the whole request:
    12 plus 13 rows are all written, 13 plus 13 are refused and neither table gains a row.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/tutorial-dynamodb-batch.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    west, west_arn = _make_table(ctx, ddb, "w")
    east, east_arn = _make_table(ctx, ddb, "e")
    role_arn = _appsync_role(ctx, iam, [west_arn, east_arn], "dynamodb:BatchWriteItem")
    api_id, endpoint = _api_with_schema(ctx, appsync)
    code = HANDLER.replace("%WEST%", west).replace("%EAST%", east)
    _wire_resolver(ctx, appsync, api_id, west, role_arn, code)

    def slots(side: str, n: int) -> list[str]:
        return [f"{side}-{i:02d}" for i in range(n)]

    def held(table: str, batch: str) -> int:
        return ddb.query(
            TableName=table,
            KeyConditionExpression="#b = :b",
            ExpressionAttributeNames={"#b": "batch"},
            ExpressionAttributeValues={":b": {"S": batch}},
            Select="COUNT",
            ConsistentRead=True,
        )["Count"]

    fits = ctx.unique_name("fits-")
    accepted = _until_role_usable(ctx, endpoint, STOCK, {"b": fits, "w": slots("w", 12), "e": slots("e", 13)})
    assert not accepted.get("errors"), f"12 plus 13 rows answered errors: {accepted!r}"
    assert accepted["data"]["stock"] == 25, f"12 plus 13 rows reported {accepted['data']!r}"
    stored = (held(west, fits), held(east, fits))
    assert stored == (12, 13), f"12 plus 13 rows left the tables holding {stored!r}"

    spills = ctx.unique_name("spills-")
    refused = _signed_post(ctx, endpoint, STOCK, {"b": spills, "w": slots("w", 13), "e": slots("e", 13)})
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"13 plus 13 rows were not refused exactly once: {refused!r}"
    text = errors[0].get("message") or ""
    got = (errors[0].get("errorType"), text.split(", Request ID:")[0])
    assert got == ("DynamoDB:DynamoDbException", TOO_MANY), f"13 plus 13 rows answered {got!r}"
    assert (refused.get("data") or {}).get("stock") is None, (
        f"the refused batch still answered data {refused.get('data')!r}")
    leaked = (held(west, spills), held(east, spills))
    assert leaked == (0, 0), f"the refused batch still wrote rows {leaked!r}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_table(ctx: Any, ddb: Any, side: str) -> tuple[str, str]:
    """An on-demand table keyed by string ``batch`` (hash) and ``slot`` (range)."""
    name = ctx.unique_name(f"sim2real-xsvc-bput{side}-")
    made = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "batch", "AttributeType": "S"},
                              {"AttributeName": "slot", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "batch", "KeyType": "HASH"},
                   {"AttributeName": "slot", "KeyType": "RANGE"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name, made["TableArn"]


def _appsync_role(ctx: Any, iam: Any, resources: list[str], action: str) -> str:
    """A role AppSync may assume that grants ``action`` on ``resources`` only."""
    name = ctx.unique_name("sim2real-xsvc-bput-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17",
              "Statement": [{"Effect": "Allow", "Action": [action], "Resource": resources}]}
    iam.put_role_policy(RoleName=name, PolicyName="batch-write", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="batch-write"), "NoSuchEntity"))
    return arn


def _api_with_schema(ctx: Any, appsync: Any) -> tuple[str, str]:
    """An AWS_IAM GraphQL API whose schema has finished building."""
    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-bput-api-"),
                                     authenticationType="AWS_IAM", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    last: dict[str, Any] = {}
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        last = appsync.get_schema_creation_status(apiId=api_id)
        if last["status"] in ("SUCCESS", "ACTIVE"):
            return api_id, api["uris"]["GRAPHQL"]
        assert last["status"] != "FAILED", f"schema build failed: {last.get('details')!r}"
        time.sleep(2)
    raise AssertionError(f"schema build did not finish: {last!r}")


def _wire_resolver(ctx: Any, appsync: Any, api_id: str, table: str, role_arn: str, code: str) -> None:
    """A DynamoDB data source and the APPSYNC_JS unit resolver on Mutation.stock."""
    appsync.create_data_source(apiId=api_id, name="shelves", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="shelves"),
                             "NotFoundException"))
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="stock",
                            dataSourceName="shelves", kind="UNIT",
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=code)
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="stock"),
        "NotFoundException"))


def _signed_post(ctx: Any, endpoint: str, query: str, variables: dict[str, Any]) -> dict[str, Any]:
    """One SigV4-signed GraphQL request to the API's published endpoint, its JSON answer."""
    url = ctx.endpoint_url(endpoint)
    payload = json.dumps({"query": query, "variables": variables})
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="POST", url=url, data=payload, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(req)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    out = urllib.request.Request(url, data=payload.encode(), method="POST", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(out, timeout=30, context=tls) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return {"httpStatus": exc.code, **json.loads(exc.read() or b"{}")}


def _until_role_usable(ctx: Any, endpoint: str, query: str, variables: dict[str, Any]) -> dict[str, Any]:
    """The first request, sent again while the new role is not yet assumable or authorized."""
    answer: dict[str, Any] = {}
    for attempt in range(8):
        answer = _signed_post(ctx, endpoint, query, variables)
        kinds = {e.get("errorType") for e in answer.get("errors") or []}
        if not kinds & {"Unauthorized", "DynamoDB:AccessDeniedException"}:
            return answer
        time.sleep(min(2 * 2 ** attempt, 15))
    return answer


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""binary-set-members-equal-once-decoded-rejected-as-duplicates."""
from __future__ import annotations

import base64
import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "binary-set-members-equal-once-decoded-rejected-as-duplicates"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Frames { slot: ID! frames: [String] }
type Query { frames(slot: ID!): Frames }
type Mutation { keepFrames(slot: ID!, frames: [String!]!): ID }
schema { query: Query mutation: Mutation }
"""

# The typed value is written as a raw BS descriptor, so the decoding under test is AppSync's own.
WRITE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'PutItem',
    key: { slot: { S: ctx.args.slot } },
    attributeValues: { frames: { BS: ctx.args.frames } },
  };
}
export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.args.slot;
}
"""

WRITE_Q = "mutation W($s: ID!, $f: [String!]!) { keepFrames(slot: $s, frames: $f) }"
JS_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

#: One payload whose base64 has room for characters outside the alphabet between its quanta.
PAYLOAD = b"calibration-block"
OTHER = b"calibration-blocks"


def _spaced(raw: bytes) -> str:
    """Base64 of ``raw`` with a space and a line break between every four-character quantum."""
    clean = base64.b64encode(raw).decode()
    return " \n".join(clean[i:i + 4] for i in range(0, len(clean), 4))


def _gone_ok(undo, *absent_codes):
    """Wrap ``undo`` for cleanup: a listed not-found code means done, any other failure raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _budget(ctx, cap_s: float) -> float:
    """A wait bound no longer than the runner allows, never below a short floor."""
    left = ctx.time_left()
    return max(15.0, min(cap_s, (left - 30.0) if left is not None else cap_s))


def _poll(ctx, read, accept, label, cap_s=150.0):
    """Re-read until ``accept`` holds; raise with the final value once the bound is spent."""
    stop = time.monotonic() + _budget(ctx, cap_s)
    while True:
        seen = read()
        if accept(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: condition not met in time, last value {seen!r}")
        time.sleep(2)


def _send(ctx, url, key, query, variables):
    """Send one GraphQL request to the published endpoint and decode its answer."""
    resp = requests.post(url, json={"query": query, "variables": variables},
                         headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify)
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()

#: Answers AppSync gives while a just-created role is not yet usable; none reaches the table.
_ROLE_NOT_READY = (
    "is not authorized to perform",
    "The security token included in the request is invalid",
    "Unable to assume role",
)


def _post(ctx, url, key, query, variables):
    """Like ``_send``, repeated while AppSync's use of the new role is still refused a grant."""
    for attempt in range(8):
        body = _send(ctx, url, key, query, variables)
        texts = [e.get("message") or "" for e in body.get("errors") or []]
        if not any(mark in t for t in texts for mark in _ROLE_NOT_READY):
            return body
        remaining = ctx.time_left()
        if remaining is not None and remaining < 60:
            break
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"the role's grant never reached AppSync: {body.get('errors')!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Two BS members whose base64 differs only in characters outside the alphabet decode to the
    same bytes, so DynamoDB refuses the set as holding duplicates and writes nothing.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-typed-values-request.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-bsdup-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "slot", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "slot", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_ok(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    table_arn = _poll(ctx, lambda: ddb.describe_table(TableName=table)["Table"],
                      lambda t: t["TableStatus"] == "ACTIVE", "table active")["TableArn"]

    role_name = ctx.unique_name("sim2real-xsvc-bsdup-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def remove_role() -> None:
        try:
            iam.delete_role_policy(RoleName=role_name, PolicyName="slots-rw")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=role_name)

    ctx.on_cleanup(_gone_ok(remove_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="slots-rw", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:GetItem"],
                       "Resource": table_arn}],
    }))

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-bsdup-"),
                                 authenticationType="API_KEY",
                                 tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=SDL.encode())
    built = _poll(ctx, lambda: gql.get_schema_creation_status(apiId=api_id),
                  lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema build")
    assert built["status"] == "SUCCESS", f"the schema build ended {built!r}"
    key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    gql.create_data_source(apiId=api_id, name="slots", type="AMAZON_DYNAMODB",
                           serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    gql.create_resolver(apiId=api_id, typeName="Mutation", fieldName="keepFrames",
                        dataSourceName="slots", runtime=JS_RUNTIME, code=WRITE)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    plain = base64.b64encode(PAYLOAD).decode()
    spaced = _spaced(PAYLOAD)
    neighbour = _spaced(OTHER)
    assert spaced != plain, "the spaced encoding must differ from the plain one as a string"

    # Repeats only wait for the new role's grant to reach AppSync.
    control = _poll(ctx, lambda: _post(ctx, url, key, WRITE_Q, {"s": "pair", "f": [plain, neighbour]}),
                    lambda b: not b.get("errors") and (b.get("data") or {}).get("keepFrames"),
                    "distinct-member write", cap_s=240.0)
    assert control["data"]["keepFrames"] == "pair", f"the control write answered {control!r}"
    kept = ddb.get_item(TableName=table, Key={"slot": {"S": "pair"}}, ConsistentRead=True)["Item"]
    assert sorted(kept["frames"]["BS"]) == sorted([PAYLOAD, OTHER]), (
        f"the control set holds {kept['frames']!r}, expected both distinct payloads"
    )

    refused = _post(ctx, url, key, WRITE_Q, {"s": "twins", "f": [plain, spaced]})
    assert (refused.get("data") or {}).get("keepFrames") is None, (
        f"the duplicate set was accepted: {refused.get('data')!r}"
    )
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error, got {errors!r}"
    # DynamoDB echoes each member re-encoded from its decoded bytes, then a per-request id.
    text, _, tail = (errors[0].get("message") or "").partition(" (Service: ")
    got = (errors[0].get("errorType"), text, tail.partition(", Request ID: ")[0])
    assert got == ("DynamoDB:DynamoDbException",
                   "1 validation error detected: One or more parameter values were invalid: "
                   f'Input collection ["{plain}","{plain}"]of type BS contains duplicates.',
                   "DynamoDb, Status Code: 400"), f"the duplicate set was refused as {errors[0]!r}"
    absent = ddb.get_item(TableName=table, Key={"slot": {"S": "twins"}}, ConsistentRead=True)
    assert "Item" not in absent, f"the refused write left an item: {absent.get('Item')!r}"

    fixed = _post(ctx, url, key, WRITE_Q, {"s": "twins", "f": [spaced, neighbour]})
    assert not fixed.get("errors"), f"the repaired set was refused: {fixed.get('errors')!r}"
    landed = ddb.get_item(TableName=table, Key={"slot": {"S": "twins"}}, ConsistentRead=True)
    assert sorted(landed["Item"]["frames"]["BS"]) == sorted([PAYLOAD, OTHER]), (
        f"the repaired write stored {landed.get('Item')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

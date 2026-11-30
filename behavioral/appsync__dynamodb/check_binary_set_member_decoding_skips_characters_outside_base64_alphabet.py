"""binary-set-member-decoding-skips-characters-outside-base64-alphabet."""
from __future__ import annotations

import base64
import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "binary-set-member-decoding-skips-characters-outside-base64-alphabet"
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

READ = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'GetItem', key: { slot: { S: ctx.args.slot } }, consistentRead: true };
}
export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

WRITE_Q = "mutation W($s: ID!, $f: [String!]!) { keepFrames(slot: $s, frames: $f) }"
READ_Q = "query R($s: ID!) { frames(slot: $s) { slot frames } }"
JS_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

#: Bytes whose base64 spans padding, '+' and '/' so every alphabet class is decoded.
FRAMES = [b"\xfb\xff\xbf\x00", b"telemetry-frame-17", b"\x10\x20"]


def _noisy(raw: bytes, salt: int) -> str:
    """Base64 of ``raw`` with whitespace and punctuation outside the alphabet woven in."""
    clean = base64.b64encode(raw).decode()
    fillers = [" ", "\n", "\t", "#", "!", "*", "\r\n"]
    out = []
    for i, ch in enumerate(clean):
        out.append(ch)
        if i % 3 == salt % 3:
            out.append(fillers[(i + salt) % len(fillers)])
    return "".join(out)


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
    """One GraphQL request to the published endpoint; returns the decoded body."""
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A BS value's base64 members are decoded RFC 2045 style: characters outside the alphabet
    are skipped, so DynamoDB stores the same bytes as for the clean encoding.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-typed-values-request.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-bsnoise-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "slot", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "slot", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_ok(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    table_arn = _poll(ctx, lambda: ddb.describe_table(TableName=table)["Table"],
                      lambda t: t["TableStatus"] == "ACTIVE", "table active")["TableArn"]

    role_name = ctx.unique_name("sim2real-xsvc-bsnoise-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def remove_role() -> None:
        try:
            iam.delete_role_policy(RoleName=role_name, PolicyName="frames-rw")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=role_name)

    ctx.on_cleanup(_gone_ok(remove_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="frames-rw", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:GetItem"],
                       "Resource": table_arn}],
    }))

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-bsnoise-"),
                                 authenticationType="API_KEY",
                                 tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=SDL.encode())
    built = _poll(ctx, lambda: gql.get_schema_creation_status(apiId=api_id),
                  lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema build")
    assert built["status"] == "SUCCESS", f"the schema build ended {built!r}"
    key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    gql.create_data_source(apiId=api_id, name="frames", type="AMAZON_DYNAMODB",
                           serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    gql.create_resolver(apiId=api_id, typeName="Mutation", fieldName="keepFrames",
                        dataSourceName="frames", runtime=JS_RUNTIME, code=WRITE)
    gql.create_resolver(apiId=api_id, typeName="Query", fieldName="frames",
                        dataSourceName="frames", runtime=JS_RUNTIME, code=READ)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    clean = [base64.b64encode(f).decode() for f in FRAMES]
    noisy = [_noisy(f, n) for n, f in enumerate(FRAMES)]
    assert all(n != c for n, c in zip(noisy, clean)), "the noisy encodings must differ"

    # Repeats only wait for the new role's grant to reach AppSync.
    first = _poll(ctx, lambda: _post(ctx, url, key, WRITE_Q, {"s": "clean", "f": clean}),
                  lambda b: not b.get("errors") and (b.get("data") or {}).get("keepFrames"),
                  "clean binary set write", cap_s=240.0)
    assert first["data"]["keepFrames"] == "clean", f"the clean write answered {first!r}"
    second = _post(ctx, url, key, WRITE_Q, {"s": "noisy", "f": noisy})
    assert not second.get("errors"), f"the noisy encodings were refused: {second.get('errors')!r}"
    assert second["data"]["keepFrames"] == "noisy", f"the noisy write answered {second!r}"

    for slot in ("clean", "noisy"):
        item = ddb.get_item(TableName=table, Key={"slot": {"S": slot}}, ConsistentRead=True)
        stored = item.get("Item")
        assert stored is not None, f"no item was written for slot {slot!r}"
        assert set(stored) == {"slot", "frames"} and set(stored["frames"]) == {"BS"}, (
            f"slot {slot!r} was stored as {stored!r}, expected one binary set attribute"
        )
        assert sorted(stored["frames"]["BS"]) == sorted(FRAMES), (
            f"slot {slot!r} holds {sorted(stored['frames']['BS'])!r}, expected {sorted(FRAMES)!r}"
        )

    read = _post(ctx, url, key, READ_Q, {"s": "noisy"})
    assert not read.get("errors"), f"reading the noisy slot failed: {read.get('errors')!r}"
    returned = (read.get("data") or {}).get("frames") or {}
    assert sorted(returned.get("frames") or []) == sorted(clean), (
        f"the resolver returned {returned!r}, expected the clean base64 of the stored bytes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

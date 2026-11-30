"""batch-get-item-resolver-past-100-keys-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-item-resolver-past-100-keys-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query { fetchMany(left: [ID!]!, right: [ID!]!): String }
schema { query: Query }
"""

# The table names are spliced in at run time; the handler reports, per table, the id of each
# slot it read or null for a slot with no item, so arity and order are visible to the caller.
HANDLER = """import { util } from '@aws-appsync/utils';
const LEFT = '__LEFT__';
const RIGHT = '__RIGHT__';
export function request(ctx) {
  const tables = {};
  if (ctx.args.left.length > 0) {
    tables[LEFT] = { keys: ctx.args.left.map((sku) => util.dynamodb.toMapValues({ sku })) };
  }
  if (ctx.args.right.length > 0) {
    tables[RIGHT] = { keys: ctx.args.right.map((sku) => util.dynamodb.toMapValues({ sku })) };
  }
  return { operation: 'BatchGetItem', tables };
}
export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  const slots = (name) => (ctx.result.data[name] || []).map((row) => (row ? row.sku : null));
  return JSON.stringify({ left: slots(LEFT), right: slots(RIGHT) });
}
"""

QUERY = "query Q($l: [ID!]!, $r: [ID!]!) { fetchMany(left: $l, right: $r) }"
JS_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
STOCKED_LEFT = {"sku-007", "sku-042", "sku-099"}
STOCKED_RIGHT = {"sku-013", "sku-050"}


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


def _send(ctx, url, key, left, right):
    """One GraphQL query to the published endpoint; returns the decoded body."""
    resp = requests.post(
        url,
        json={"query": QUERY, "variables": {"l": left, "r": right}},
        headers={"x-api-key": key},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()

#: Answers AppSync gives while a just-created role is not yet usable; none reaches the table.
_ROLE_NOT_READY = (
    "is not authorized to perform",
    "The security token included in the request is invalid",
    "Unable to assume role",
)


def _post(ctx, url, key, left, right):
    """Like ``_send``, repeated while AppSync's use of the new role is still refused a grant."""
    for attempt in range(8):
        body = _send(ctx, url, key, left, right)
        texts = [e.get("message") or "" for e in body.get("errors") or []]
        if not any(mark in t for t in texts for mark in _ROLE_NOT_READY):
            return body
        remaining = ctx.time_left()
        if remaining is not None and remaining < 60:
            break
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"the role's grant never reached AppSync: {body.get('errors')!r}")


def _ids(start: int, count: int) -> list[str]:
    return [f"sku-{n:03d}" for n in range(start, start + count)]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A BatchGetItem resolver keeps DynamoDB's 100-key cap per table and across its tables:
    100 keys answer slot for slot, while 101 in one table or 50+51 over two are refused whole.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-batch-get-item.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_BatchGetItem.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")

    arns = {}
    names = {}
    for side in ("left", "right"):
        name = ctx.unique_name(f"sim2real-xsvc-bgcap-{side}-")
        ddb.create_table(
            TableName=name, BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
            KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_gone_ok(lambda n=name: ddb.delete_table(TableName=n),
                                "ResourceNotFoundException"))
        names[side] = name
    for side, name in names.items():
        desc = _poll(ctx, lambda n=name: ddb.describe_table(TableName=n)["Table"],
                     lambda t: t["TableStatus"] == "ACTIVE", f"{side} table active")
        arns[side] = desc["TableArn"]
    for side, stocked in (("left", STOCKED_LEFT), ("right", STOCKED_RIGHT)):
        for sku in sorted(stocked):
            ddb.put_item(TableName=names[side], Item={"sku": {"S": sku}})

    role_name = ctx.unique_name("sim2real-xsvc-bgcap-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def remove_role() -> None:
        try:
            iam.delete_role_policy(RoleName=role_name, PolicyName="batch-read")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=role_name)

    ctx.on_cleanup(_gone_ok(remove_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="batch-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:BatchGetItem",
                       "Resource": sorted(arns.values())}],
    }))

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-bgcap-"),
                                 authenticationType="API_KEY",
                                 tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=SDL.encode())
    built = _poll(ctx, lambda: gql.get_schema_creation_status(apiId=api_id),
                  lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema build")
    assert built["status"] == "SUCCESS", f"the schema build ended {built!r}"
    key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    gql.create_data_source(apiId=api_id, name="stock", type="AMAZON_DYNAMODB",
                           serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": names["left"], "awsRegion": ctx.region})
    code = HANDLER.replace("__LEFT__", names["left"]).replace("__RIGHT__", names["right"])
    gql.create_resolver(apiId=api_id, typeName="Query", fieldName="fetchMany",
                        dataSourceName="stock", runtime=JS_RUNTIME, code=code)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    hundred = _ids(0, 100)
    # Repeats only wait for the new role's grant to reach AppSync.
    ok = _poll(ctx, lambda: _post(ctx, url, key, hundred, []),
               lambda b: not b.get("errors") and (b.get("data") or {}).get("fetchMany"),
               "100-key batch read", cap_s=240.0)
    slots = json.loads(ok["data"]["fetchMany"])
    assert len(slots["left"]) == 100 and slots["right"] == [], (
        f"100 keys gave {len(slots['left'])} left slots and right {slots['right']!r}"
    )
    want = [sku if sku in STOCKED_LEFT else None for sku in hundred]
    assert slots["left"] == want, f"slots out of request order or wrong: {slots['left']!r}"

    split = _post(ctx, url, key, _ids(0, 50), _ids(50, 50))
    assert not split.get("errors"), f"50+50 keys over two tables was refused: {split['errors']!r}"
    halves = json.loads(split["data"]["fetchMany"])
    assert [s for s in halves["left"] if s] == ["sku-007", "sku-042"], (
        f"left half of the 50+50 read found {halves['left']!r}"
    )
    assert len(halves["right"]) == 50 and [s for s in halves["right"] if s] == ["sku-050"], (
        f"right half of the 50+50 read found {halves['right']!r}"
    )

    # The per-table refusal names the over-cap table; it is matched in place, then held to a
    # fixed placeholder so the rest of the text is compared whole.
    per_table = (
        "1 validation error detected: Value at 'RequestItems.<table>.member.Keys' "
        "failed to satisfy constraint: Member must have length less than or equal to 100"
    )
    aggregate = "Too many items requested for the BatchGetItem call"
    for label, left, right, head in (("101 keys in one table", _ids(0, 101), [], per_table),
                                     ("50+51 keys over two tables", _ids(0, 50), _ids(50, 51),
                                      aggregate)):
        body = _post(ctx, url, key, left, right)
        assert (body.get("data") or {}).get("fetchMany") is None, (
            f"{label}: the over-cap read returned data {body.get('data')!r}"
        )
        errors = body.get("errors") or []
        assert len(errors) == 1, f"{label}: expected one GraphQL error, got {errors!r}"
        # DynamoDB's text is followed by its service, status and a per-request id.
        text, _, tail = (errors[0].get("message") or "").partition(" (Service: ")
        shaped = text.replace(f"'RequestItems.{names['left']}.", "'RequestItems.<table>.")
        got = (errors[0].get("errorType"), shaped, tail.partition(", Request ID: ")[0])
        assert got == ("DynamoDB:DynamoDbException", head, "DynamoDb, Status Code: 400"), (
            f"{label}: refusal was {errors[0]!r}"
        )

    again = _post(ctx, url, key, hundred, [])
    assert not again.get("errors"), f"the 100-key read failed after the refusals: {again!r}"
    assert json.loads(again["data"]["fetchMany"])["left"] == want, (
        f"the 100-key read changed after the refusals: {again['data']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

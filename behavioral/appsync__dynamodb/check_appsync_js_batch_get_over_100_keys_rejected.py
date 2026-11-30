"""appsync-js-batch-get-over-100-keys-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-batch-get-over-100-keys-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
LIMIT = 100

SCHEMA = """
type Crate { label: ID! weight: Int }
type Query { fetchCrates(labels: [ID!]!): [Crate] }
schema { query: Query }
"""

FETCH_CODE = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const keys = ctx.args.labels.map((label) => util.dynamodb.toMapValues({ label }));
  return { operation: 'BatchGetItem', tables: { '__TABLE__': { keys, consistentRead: true } } };
}

export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  const pending = ctx.result.unprocessedKeys['__TABLE__'] || [];
  if (pending.length) { util.error('unprocessed keys: ' + pending.length, 'Unprocessed'); }
  return ctx.result.data['__TABLE__'];
}
"""

REFUSED_TYPE = "DynamoDB:DynamoDbException"


TOO_MANY_HEAD = "1 validation error detected: Value at 'RequestItems."
TOO_MANY_TAIL = (
    ".member.Keys' failed to satisfy constraint: "
    f"Member must have length less than or equal to {LIMIT}"
)


def _around_table(message):
    """(text up to the member path's table segment, whether that segment is non-empty, the rest)."""
    head, sep, rest = message.partition("RequestItems.")
    segment, sep2, tail = rest.partition(".member.Keys")
    return head + sep, bool(segment), sep2 + tail

REFUSED_ORIGIN = "Service: DynamoDb, Status Code: 400"

FETCH = "query F($l: [ID!]!) { fetchCrates(labels: $l) { label weight } }"

def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _deadline(ctx, cap_s):
    left = ctx.time_left()
    span = cap_s if left is None else max(5.0, min(cap_s, left - 20.0))
    return time.monotonic() + span


def _ssl_context(ctx):
    verify = ctx.http_verify
    if verify is False:
        loose = ssl.create_default_context()
        loose.check_hostname = False
        loose.verify_mode = ssl.CERT_NONE
        return loose
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post(ctx, url, key, query, variables):
    """POST one GraphQL operation with the API key; return the decoded body."""
    payload = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(
        url, data=payload, method="POST",
        headers={"content-type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx)) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return {"http_status": exc.code, "raw": exc.read().decode(errors="replace")[:400]}


def _role_settling(body):
    """True while the data source role created moments ago is not yet usable by AppSync."""
    texts = " ".join(str(e.get("message", "")) for e in body.get("errors") or [])
    return "assume role" in texts or "not authorized to perform" in texts or "security token" in texts


def _first_read(ctx, url, key, query, variables):
    """The first request through a new role, repeated (at most 10 times) while the role settles."""
    end = _deadline(ctx, 120.0)
    pause = 2.0
    for _ in range(10):
        body = _post(ctx, url, key, query, variables)
        if not _role_settling(body) or time.monotonic() >= end:
            return body
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    return body



def _refusal(body):
    """(errorType, message head, origin without its request id) of a single-error answer."""
    errors = body.get("errors") or []
    assert len(errors) == 1, f"expected exactly one GraphQL error, got {str(body)[:600]}"
    message = str(errors[0].get("message", ""))
    head, _, tail = message.partition(" (Service: ")
    return errors[0].get("errorType"), head, "Service: " + tail.split(", Request ID: ")[0]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A BatchGetItem resolver fetches all 100 keys it is given, and a 101st key breaks
    DynamoDB's fixed 100-key batch limit: the whole batch is refused and returns no item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-resolver-reference-dynamodb.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_BatchGetItem.html
    """
    appsync, ddb, iam = ctx.client("appsync"), ctx.client("dynamodb"), ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-crates-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "label", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "label", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    labels = [f"cr-{n:03d}" for n in range(LIMIT + 1)]
    weights = {label: 1000 - n for n, label in enumerate(labels)}
    for start in range(0, LIMIT + 1, 25):
        puts = [{"PutRequest": {"Item": {"label": {"S": lb}, "weight": {"N": str(weights[lb])}}}}
                for lb in labels[start:start + 25]]
        left = ddb.batch_write_item(RequestItems={table: puts}).get("UnprocessedItems") or {}
        assert not left, f"seeding left unprocessed items: {left!r}"

    role = ctx.unique_name("sim2real-xsvc-craterole-")
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="batch-read-crates", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:BatchGetItem", "Resource": table_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="batch-read-crates"), "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-crateapi-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    end = _deadline(ctx, 120.0)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE", "FAILED"):
            break
        if time.monotonic() >= end:
            raise AssertionError(f"schema creation never finished; last status {state!r}")
        time.sleep(2)
    assert state["status"] in ("SUCCESS", "ACTIVE"), f"schema creation ended {state!r}"

    appsync.create_data_source(
        apiId=api_id, name="crates", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="fetchCrates",
                            dataSourceName="crates", runtime=RUNTIME,
                            code=FETCH_CODE.replace("__TABLE__", table))
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    def fetched(body):
        crates = (body.get("data") or {}).get("fetchCrates") or []
        return sorted((c["label"], c["weight"]) for c in crates if c)

    body = _first_read(ctx, url, api_key, FETCH, {"l": labels[:LIMIT]})
    assert not body.get("errors"), f"a {LIMIT}-key batch answered errors: {str(body)[:600]}"
    want = sorted((lb, weights[lb]) for lb in labels[:LIMIT])
    assert fetched(body) == want, (
        f"a {LIMIT}-key batch must return each stored item once; got {len(fetched(body))} items"
    )

    body = _post(ctx, url, api_key, FETCH, {"l": labels})
    assert body.get("data") == {"fetchCrates": None}, (
        f"the refused {LIMIT + 1}-key batch must null its field: {str(body)[:600]}"
    )
    error_type, message, origin = _refusal(body)
    got = (error_type, *_around_table(message), origin)
    expected = (REFUSED_TYPE, TOO_MANY_HEAD, True, TOO_MANY_TAIL, REFUSED_ORIGIN)
    assert got == expected, f"{LIMIT + 1} keys: expected {expected!r}, got {got!r}"

    body = _post(ctx, url, api_key, FETCH, {"l": labels[1:]})
    assert not body.get("errors"), f"the batch less its first key answered errors: {str(body)[:600]}"
    want = sorted((lb, weights[lb]) for lb in labels[1:])
    assert fetched(body) == want, (
        f"the same batch less its first key must return those {LIMIT} items; got {len(fetched(body))}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

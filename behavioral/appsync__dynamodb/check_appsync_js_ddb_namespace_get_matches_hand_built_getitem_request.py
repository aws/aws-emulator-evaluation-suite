"""appsync-js-ddb-namespace-get-matches-hand-built-getitem-request."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-ddb-namespace-get-matches-hand-built-getitem-request"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

SCHEMA = """
type Shelf { code: ID! title: String copies: Int shelves: [String] meta: Meta lent: Boolean }
type Meta { floor: Int wing: String }
type Query { helperShelf(code: ID!): Shelf manualShelf(code: ID!): Shelf }
schema { query: Query }
"""

HELPER_CODE = """
import { util } from '@aws-appsync/utils';
import * as ddb from '@aws-appsync/utils/dynamodb';

export function request(ctx) {
  return ddb.get({ key: { code: ctx.args.code }, consistentRead: true });
}

export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

MANUAL_CODE = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: 'GetItem',
    key: util.dynamodb.toMapValues({ code: ctx.args.code }),
    consistentRead: true,
  };
}

export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

READ_BOTH = (
    "query Both($code: ID!) {"
    " helperShelf(code: $code) { code title copies shelves meta { floor wing } lent }"
    " manualShelf(code: $code) { code title copies shelves meta { floor wing } lent } }"
)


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


def _build_api(ctx, appsync, ddb, iam):
    """An API-key GraphQL API with one GetItem-capable DynamoDB data source on a fresh table."""
    table = ctx.unique_name("sim2real-xsvc-shelf-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "code", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "code", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-shelfrole-")
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-shelf", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-shelf"),
                             "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-shelfapi-"), authenticationType="API_KEY",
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
        apiId=api_id, name="shelves", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    for field, code in (("helperShelf", HELPER_CODE), ("manualShelf", MANUAL_CODE)):
        appsync.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                                dataSourceName="shelves", runtime=RUNTIME, code=code)
    return table, api_key, ctx.endpoint_url(api["uris"]["GRAPHQL"])


def _evaluated_request(appsync, code, shelf_code):
    """The request object AppSync's request handler builds for ``code`` with one argument."""
    out = appsync.evaluate_code(
        runtime=RUNTIME, code=code, function="request",
        context=json.dumps({"arguments": {"code": shelf_code}}),
    )
    assert not out.get("error"), f"evaluating the request handler failed: {out.get('error')!r}"
    return json.loads(out["evaluationResult"])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """ddb.get() from the DynamoDB module builds the same GetItem request as a hand-written
    operation, key and consistentRead object, and both resolvers read identical typed items.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    """
    appsync, ddb, iam = ctx.client("appsync"), ctx.client("dynamodb"), ctx.client("iam")
    table, api_key, url = _build_api(ctx, appsync, ddb, iam)

    shelf = "sh-" + table[-10:]
    built = _evaluated_request(appsync, HELPER_CODE, shelf)
    by_hand = _evaluated_request(appsync, MANUAL_CODE, shelf)
    want_request = {"operation": "GetItem", "key": {"code": {"S": shelf}}, "consistentRead": True}
    assert by_hand == want_request, f"the hand-built request evaluated to {by_hand!r}"
    assert built == by_hand, f"ddb.get() built {built!r}, the hand-built request is {by_hand!r}"

    ddb.put_item(TableName=table, Item={
        "code": {"S": shelf}, "title": {"S": "atlas of tides"}, "copies": {"N": "3"},
        "shelves": {"L": [{"S": "b2"}, {"S": "c7"}]},
        "meta": {"M": {"floor": {"N": "2"}, "wing": {"S": "east"}}}, "lent": {"BOOL": True},
    })
    want = {"code": shelf, "title": "atlas of tides", "copies": 3, "shelves": ["b2", "c7"],
            "meta": {"floor": 2, "wing": "east"}, "lent": True}
    body = _first_read(ctx, url, api_key, READ_BOTH, {"code": shelf})
    assert body == {"data": {"helperShelf": want, "manualShelf": want}}, (
        f"both resolvers must read the stored item as {want!r}, got {body!r}"
    )

    missing = shelf + "-none"
    body = _post(ctx, url, api_key, READ_BOTH, {"code": missing})
    assert body == {"data": {"helperShelf": None, "manualShelf": None}}, (
        f"a key the table does not hold must read null through both resolvers, got {body!r}"
    )

    ddb.update_item(TableName=table, Key={"code": {"S": shelf}},
                    UpdateExpression="SET copies = :c REMOVE lent",
                    ExpressionAttributeValues={":c": {"N": "4"}})
    changed = {**want, "copies": 4, "lent": None}
    body = _post(ctx, url, api_key, READ_BOTH, {"code": shelf})
    assert body == {"data": {"helperShelf": changed, "manualShelf": changed}}, (
        f"consistent reads right after a direct table update must both show {changed!r}, got {body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

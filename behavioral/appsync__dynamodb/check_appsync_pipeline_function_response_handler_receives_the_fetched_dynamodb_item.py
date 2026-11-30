"""appsync-pipeline-function-response-handler-receives-the-fetched-dynamodb-item."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-pipeline-function-response-handler-receives-the-fetched-dynamodb-item"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

LABEL = [{"Key": "sim2real", "Value": CHECK}]
JS = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

SDL = """
type Summary {
  found: Boolean!
  shape: [String!]!
  total: Float
  colors: [String!]
  dims: AWSJSON
  fragile: Boolean
}
type Query {
  summarize(sku: ID!): Summary
}
schema { query: Query }
"""

# The function's response handler sees DynamoDB's answer as ctx.result and derives from it.
FETCH_CODE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'GetItem', key: util.dynamodb.toMapValues({ sku: ctx.args.sku }),
           consistentRead: true };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  const got = ctx.result;
  if (!got) { return { found: false, shape: [], total: null, colors: null, dims: null, fragile: null }; }
  const shape = Object.keys(got).sort().map((k) => {
    const v = got[k];
    const kind = v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v;
    return `${k}:${kind}`;
  });
  return { found: true, shape, total: got.qty * got.price, colors: got.colors,
           dims: got.dims, fragile: got.fragile };
}
"""

PIPELINE_CODE = """export function request(ctx) { return {}; }
export function response(ctx) { return ctx.prev.result; }
"""

ASK = "query Ask($sku: ID!) { summarize(sku: $sku) { found shape total colors dims fragile } }"


def _gone(undo, *missing):
    """A teardown that tolerates only the resource's own not-found codes."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_it


def _until(ctx, probe, done, what, cap_s=180.0):
    """Re-read ``probe`` every 2 s until ``done`` holds; raise naming the last read otherwise."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(10.0, min(cap_s, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last read {last!r}")
        time.sleep(2)


def _stock_table(ctx, ddb):
    name = ctx.unique_name("sim2real-xsvc-stock-")
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST", Tags=LABEL,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
    )

    def drop() -> None:
        ddb.delete_table(TableName=name)
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    ctx.on_cleanup(_gone(drop, "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name, ddb.describe_table(TableName=name)["Table"]["TableArn"]


def _reader_role(ctx, iam, table_arn):
    name = ctx.unique_name("sim2real-xsvc-stock-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["dynamodb:GetItem"], "Resource": table_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="stock-read", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="stock-read"),
                         "NoSuchEntity"))
    return arn


def _still_there(appsync, api_id) -> bool:
    try:
        appsync.get_graphql_api(apiId=api_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return False
        raise
    return True


def _new_api(ctx, appsync):
    made = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-stock-api-"),
                                      authenticationType="API_KEY", tags={"sim2real": CHECK})
    api_id = made["graphqlApi"]["apiId"]

    def drop() -> None:
        appsync.delete_graphql_api(apiId=api_id)
        _until(ctx, lambda: _still_there(appsync, api_id), lambda t: not t, "API deletion", 60.0)

    ctx.on_cleanup(_gone(drop, "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    state = _until(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                   lambda s: s in ("SUCCESS", "FAILED"), "schema creation")
    assert state == "SUCCESS", f"schema creation ended in {state!r}, expected 'SUCCESS'"
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    return api_id, made["graphqlApi"]["uris"]["GRAPHQL"], key


def _past_role_propagation(ctx, send):
    """``send()`` again while AppSync cannot yet assume the new data source role, at most 10 times."""
    pause = 1.0
    for _ in range(10):
        out = send()
        if not any(e.get("errorType") == "Unauthorized"
                   and str(e.get("message", "")).startswith("Unable to assume role")
                   for e in out.get("errors") or []):
            return out
        left = ctx.time_left()
        if left is not None and left < 40:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"AppSync still could not assume the data source role: {out!r}")


def _tls(verify):
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _ask(ctx, url, key, sku):
    """The summarize query for ``sku`` sent with the API key; the decoded response body."""
    payload = json.dumps({"query": ASK, "variables": {"sku": sku}}).encode()
    req = urllib.request.Request(url, data=payload, method="POST",
                                 headers={"Content-Type": "application/json", "x-api-key": key})

    def send():
        try:
            with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            raise AssertionError(f"GraphQL POST answered HTTP {exc.code}: {exc.read()[:300]!r}")

    return _past_role_propagation(ctx, send)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A pipeline function's response handler gets the item DynamoDB returned, converted to plain
    values, and null for an absent key; each request reads the item as DynamoDB now holds it.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-resolver-reference-dynamodb.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table, table_arn = _stock_table(ctx, ddb)
    role_arn = _reader_role(ctx, iam, table_arn)
    api_id, published, key = _new_api(ctx, appsync)
    source = ctx.unique_name("stock_").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=source, type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    fn_id = appsync.create_function(apiId=api_id, name=ctx.unique_name("fetch_").replace("-", "_"),
                                    dataSourceName=source, runtime=JS,
                                    code=FETCH_CODE)["functionConfiguration"]["functionId"]
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="summarize", kind="PIPELINE",
                            pipelineConfig={"functions": [fn_id]}, runtime=JS, code=PIPELINE_CODE)
    url = ctx.endpoint_url(published)

    sku = "sku-41"
    ddb.put_item(TableName=table, Item={
        "sku": {"S": sku}, "qty": {"N": "3"}, "price": {"N": "2.5"},
        "colors": {"SS": ["teal", "amber"]}, "dims": {"M": {"w": {"N": "4"}}},
        "fragile": {"BOOL": True}, "note": {"NULL": True},
    })
    # The new role becomes usable a little after it is created; ask until the function answers.
    first = _until(ctx, lambda: _ask(ctx, url, key, sku),
                   lambda out: "errors" not in out and (out.get("data") or {}).get("summarize"),
                   "the first read through the new role")["data"]["summarize"]
    want_shape = ["colors:array", "dims:object", "fragile:boolean", "note:null", "price:number",
                  "qty:number", "sku:string"]
    got = {k: first[k] for k in ("found", "shape", "total")}
    assert got == {"found": True, "shape": want_shape, "total": 7.5}, (
        f"the response handler derived {got!r} from the stored item, expected found, "
        f"shape {want_shape!r} and total 7.5"
    )
    # A string set reaches the handler as an array of its members, in no promised order.
    assert isinstance(first["colors"], list) and sorted(first["colors"]) == ["amber", "teal"], (
        f"the handler saw colors as {first['colors']!r}, expected exactly 'amber' and 'teal'"
    )
    assert json.loads(first["dims"]) == {"w": 4}, (
        f"the handler saw dims as {first['dims']!r}, expected the map {{'w': 4}}"
    )
    assert first["fragile"] is True, f"the handler saw fragile as {first['fragile']!r}, expected true"

    ddb.update_item(TableName=table, Key={"sku": {"S": sku}}, UpdateExpression="SET qty = :q",
                    ExpressionAttributeValues={":q": {"N": "4"}})
    out = _ask(ctx, url, key, sku)
    assert "errors" not in out and out["data"]["summarize"]["total"] == 10.0, (
        f"after qty became 4 in DynamoDB the handler answered {out!r}, expected total 10.0"
    )

    out = _ask(ctx, url, key, "sku-missing")
    assert "errors" not in out and out["data"]["summarize"] == {
        "found": False, "shape": [], "total": None, "colors": None, "dims": None,
        "fragile": None}, (
        f"for an absent key the handler answered {out!r}, expected a null ctx.result"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

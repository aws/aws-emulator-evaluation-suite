"""appsync-bare-scan-request-returns-every-item-in-the-table."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-bare-scan-request-returns-every-item-in-the-table"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Book { isbn: ID! title: String pages: Int shelves: [String] }
type Shelf { items: [Book] nextToken: String scannedCount: Int }
type Query { everything: Shelf }
schema { query: Query }
"""

SCAN_ALL = """
import { util } from '@aws-appsync/utils';
export function request(ctx) { return { operation: 'Scan' }; }
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

BOOKS = {
    "isbn-a": {"title": {"S": "Tide Tables"}, "pages": {"N": "120"}},
    "isbn-b": {"title": {"S": "Salt Roads"}, "shelves": {"L": [{"S": "north"}, {"S": "east"}]}},
    "isbn-c": {"pages": {"N": "7"}},
    "isbn-d": {"title": {"S": "Quiet Harbour"}},
    "isbn-e": {"title": {"S": "Lantern Hours"}, "pages": {"N": "455"}},
    "isbn-f": {},
}

QUERY = "query { everything { items { isbn title pages shelves } nextToken scannedCount } }"


def _gone_ok(undo, *codes):
    """Cleanup that treats only the listed not-found codes as already deleted."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _tls(verify):
    """An SSL context for ``ctx.http_verify``: a CA bundle path, verify, or not verify."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _post(ctx, url, key):
    """One GraphQL POST with the API key; returns ``(http status, parsed body)``."""
    data = json.dumps({"query": QUERY}).encode()
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "Content-Type": "application/json", "x-api-key": key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _expected(store):
    """The GraphQL view of the stored books, keyed by isbn, with unset fields as null."""
    out = {}
    for isbn, attrs in store.items():
        out[isbn] = {
            "isbn": isbn,
            "title": attrs["title"]["S"] if "title" in attrs else None,
            "pages": int(attrs["pages"]["N"]) if "pages" in attrs else None,
            "shelves": [v["S"] for v in attrs["shelves"]["L"]] if "shelves" in attrs else None,
        }
    return out


def _scan_until(ctx, url, key, want, budget_s):
    """Scan until every item, and only those, comes back; a scan reads eventually consistently."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    last = None
    for _ in range(25):
        status, body = _post(ctx, url, key)
        errors = body.get("errors") or []
        page = (body.get("data") or {}).get("everything")
        if status == 200 and not errors and page is not None:
            got = {b["isbn"]: b for b in page["items"]}
            last = (len(page["items"]), page)
            if got == want and len(page["items"]) == len(want):
                return page
        else:
            last = (status, body)
        if time.monotonic() + pause > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"scan never returned exactly {sorted(want)!r}; last answer {last!r}")


def _drop_table(ddb, table):
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _drop_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A function returning only { operation: 'Scan' } reads the whole table: every stored item,
    with each attribute it holds, no pagination token, and an item deleted later is no longer listed.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-scan.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-scanall-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=marker,
        KeySchema=[{"AttributeName": "isbn", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "isbn", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-scanall-")
    role_arn = iam.create_role(
        RoleName=role, Tags=marker,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="books", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:Scan"], "Resource": table_arn}]}))

    api = gql.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-scanall-"),
                                 authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = gql.create_api_key(apiId=api_id, expires=int(time.time()) + 3 * 86400)["apiKey"]["id"]

    gql.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + 120
    while True:
        state = gql.get_schema_creation_status(apiId=api_id)["status"]
        if state in ("SUCCESS", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert state == "SUCCESS", f"schema creation ended in {state!r}"

    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    store = {}
    for isbn, attrs in BOOKS.items():
        ddb.put_item(TableName=table, Item={"isbn": {"S": isbn}, **attrs})
        store[isbn] = attrs

    gql.create_data_source(apiId=api_id, name="books", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    gql.create_resolver(apiId=api_id, typeName="Query", fieldName="everything", kind="UNIT",
                        dataSourceName="books", runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
                        code=SCAN_ALL)
    url, _ = ctx.endpoint_route(api["uris"]["GRAPHQL"])

    # The first answers can be refusals while the new key and role propagate; the poll waits them out.
    budget = max(30.0, min(180.0, (ctx.time_left() or 300.0) - 120.0))
    page = _scan_until(ctx, url, key, _expected(store), budget)
    assert page["nextToken"] is None, f"a scan that read the whole table returned a token: {page!r}"
    assert page["scannedCount"] == len(BOOKS), (
        f"scannedCount was {page['scannedCount']!r}, expected {len(BOOKS)} with no filter")

    ddb.delete_item(TableName=table, Key={"isbn": {"S": "isbn-b"}})
    del store["isbn-b"]
    page = _scan_until(ctx, url, key, _expected(store), budget)
    assert page["scannedCount"] == len(store), (
        f"after one delete scannedCount was {page['scannedCount']!r}, expected {len(store)}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

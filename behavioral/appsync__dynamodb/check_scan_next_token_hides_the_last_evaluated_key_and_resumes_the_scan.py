"""scan-next-token-hides-the-last-evaluated-key-and-resumes-the-scan."""
from __future__ import annotations

import base64
import binascii
import json
import ssl
import time
import urllib.error
import urllib.request
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scan-next-token-hides-the-last-evaluated-key-and-resumes-the-scan"
GROUP = "pagination"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Card { id: ID! word: String }
type CardPage { items: [Card] nextToken: String }
type Query { cards(limit: Int!, nextToken: String): CardPage }
schema { query: Query }
"""

RESOLVER_JS = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const scan = { operation: 'Scan', limit: ctx.args.limit, consistentRead: true };
  if (ctx.args.nextToken) {
    scan.nextToken = ctx.args.nextToken;
  }
  return scan;
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return { items: ctx.result.items, nextToken: ctx.result.nextToken };
}
"""

CARDS = """query Cards($limit: Int!, $nextToken: String) {
  cards(limit: $limit, nextToken: $nextToken) { items { id word } nextToken }
}"""

# A new data source role answers these until IAM has propagated it to every AppSync host.
_PROPAGATION_HINTS = (
    "not authorized",
    "AccessDenied",
    "Unable to assume role",
    "The security token included in the request is invalid",
)


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_left(ctx, cap_s, floor_s=20.0):
    left = ctx.time_left()
    return cap_s if left is None else max(floor_s, min(cap_s, left - 30.0))


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _make_role(ctx, iam, principal, policy=None):
    name = ctx.unique_name("sim2real-xsvc-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: _drop_role(iam, n), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(policy))
    return arn


def _make_table(ctx, ddb):
    name = ctx.unique_name("sim2real-xsvc-cards-")
    arn = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name, arn


def _make_api(ctx, appsync):
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-api-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id, description="sim2real cards caller")["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + _wait_left(ctx, 120.0)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            break
        assert status["status"] != "FAILED", f"schema creation failed: {status!r}"
        assert time.monotonic() < deadline, f"schema never became active: {status!r}"
        time.sleep(2)
    return api_id, ctx.endpoint_url(api["uris"]["GRAPHQL"]), key


def _ssl_context(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _graphql(ctx, url, key, query, variables):
    body = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(
        url, data=body, method="POST", headers={"content-type": "application/json", "x-api-key": key}
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx)) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _graphql_once_authorized(ctx, url, key, query, variables):
    """Send one operation, re-sending only while the data source role is still propagating."""
    deadline = time.monotonic() + _wait_left(ctx, 90.0)
    for attempt in range(10):
        status, body = _graphql(ctx, url, key, query, variables)
        messages = " ".join(e.get("message", "") for e in body.get("errors") or [])
        if not any(h in messages for h in _PROPAGATION_HINTS):
            return status, body
        if attempt == 9 or time.monotonic() > deadline:
            return status, body
        time.sleep(min(2.0 * (attempt + 1), 8.0))
    return status, body


def _decodings(data):
    """``data`` read as hex and as either base64 alphabet, each reading that decodes."""
    text = data.strip()
    try:
        yield binascii.unhexlify(text)
    except (binascii.Error, ValueError):
        pass
    padded = text + b"=" * (-len(text) % 4)
    for decode in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            yield decode(padded)
        except (binascii.Error, ValueError):
            continue


def _inflate(data):
    """``data`` decompressed as zlib, gzip or raw deflate, each form that inflates."""
    for wbits in (15, 31, -15):
        try:
            yield zlib.decompress(data, wbits)
        except zlib.error:
            continue


def _readings(token):
    """The token as sent and every hex or base64 decoding of it two levels deep, each also inflated."""
    seen, level = [], [token.encode()]
    for depth in range(3):
        level = [form for raw in level for form in (raw, *_inflate(raw))]
        seen.extend(level)
        if depth < 2:
            level = [dec for raw in level for dec in _decodings(raw)]
    return seen


def _unescaped(raw):
    """``raw`` with backslash escapes (JSON ``\\uXXXX`` among them) resolved."""
    return raw.decode("unicode_escape", "ignore").encode("utf-8", "ignore")


def _leaks(token, needles):
    """Each needle readable as a substring of any reading of the token, escaped or not."""
    readings = [form for raw in _readings(token) for form in (raw, _unescaped(raw))]
    return sorted({n for n in needles for raw in readings if n.encode() in raw})


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Scan resolver's nextToken never exposes the key DynamoDB's LastEvaluatedKey names, read plain,
    escaped, hex- or base64-decoded two levels deep or inflated, yet handing it back resumes the scan
    until every item is returned exactly once.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-scan.html
    """
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")
    appsync = ctx.client("appsync")

    table, table_arn = _make_table(ctx, ddb)
    source_role = _make_role(
        ctx,
        iam,
        "appsync.amazonaws.com",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "dynamodb:Scan", "Resource": table_arn}],
        },
    )

    api_id, url, key = _make_api(ctx, appsync)
    appsync.create_data_source(
        apiId=api_id,
        name="CardTable",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=source_role,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="cards",
        dataSourceName="CardTable",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=RESOLVER_JS,
    )

    seeded = {}
    for word in ("amber", "cobalt", "saffron"):
        card = ctx.unique_name(f"card-{word}-")
        seeded[card] = f"{word}{card[-6:]}"
        ddb.put_item(TableName=table, Item={"id": {"S": card}, "word": {"S": seeded[card]}})
    secrets = set(seeded) | set(seeded.values())

    raw = ddb.scan(TableName=table, Limit=1, ConsistentRead=True)
    raw_key = raw.get("LastEvaluatedKey")
    assert raw_key is not None and set(raw_key) == {"id"} and raw_key["id"].get("S") in seeded, (
        f"DynamoDB's own one-item scan named LastEvaluatedKey {raw_key!r}, expected one of the seeded ids"
    )

    tokens, collected = [], []
    status, body = _graphql_once_authorized(ctx, url, key, CARDS, {"limit": 1})
    for _ in range(8):
        assert status == 200 and not body.get("errors"), (
            f"page {len(tokens) + 1} of the scan failed: HTTP {status}, body {body!r}"
        )
        page = body["data"]["cards"]
        assert len(page["items"]) <= 1, f"a limit-1 scan page held {len(page['items'])} items: {page!r}"
        collected.extend(page["items"])
        token = page["nextToken"]
        if token is None:
            break
        tokens.append(token)
        status, body = _graphql_once_authorized(ctx, url, key, CARDS, {"limit": 1, "nextToken": token})
    else:
        raise AssertionError(f"the scan was still paging after 8 pages; collected {collected!r}")

    assert tokens and all(isinstance(t, str) and t for t in tokens), (
        f"a limit-1 scan over three items handed back no usable nextToken: {tokens!r}"
    )
    leaked = {i: _leaks(t, secrets) for i, t in enumerate(tokens) if _leaks(t, secrets)}
    assert not leaked, f"nextToken values exposed stored key or attribute values: {leaked!r}"
    key_forms = {json.dumps(raw_key), json.dumps(raw_key, separators=(",", ":"))}
    carried = {i: _leaks(t, key_forms) for i, t in enumerate(tokens) if _leaks(t, key_forms)}
    assert not carried, f"nextToken values carried DynamoDB's LastEvaluatedKey document: {carried!r}"

    got = sorted((c["id"], c["word"]) for c in collected)
    assert got == sorted(seeded.items()), (
        f"resuming with each nextToken returned {got!r}, expected every seeded item exactly once"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

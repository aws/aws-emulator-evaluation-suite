"""js-scan-all-projected-attributes-without-index-rejected."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-scan-all-projected-attributes-without-index-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

INDEX = "byShelf"

SDL = """schema { query: Query }
type Book { isbn: ID shelf: String blurb: String }
type Shelf { books: [Book] }
type Query { projected(viaIndex: Boolean!): Shelf }
"""

# The only difference between the two requests is whether the Scan names the index.
RESOLVER = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const scan = { operation: 'Scan', select: 'ALL_PROJECTED_ATTRIBUTES' };
  if (ctx.args.viaIndex) {
    scan.index = '@@INDEX@@';
  }
  return scan;
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return { books: ctx.result.items };
}
"""

QUERY = "query Q($v: Boolean!) { projected(viaIndex: $v) { books { isbn shelf blurb } } }"

PROPAGATING = (
    "Unable to assume role",
    "The security token included in the request is invalid",
    "is not authorized to perform",
)


def _undo(fn, *gone):
    """A cleanup that raises on a failed delete unless the code says it is already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _budget(ctx, cap_s):
    """Seconds a wait may take: ``cap_s`` bounded by what the runner leaves, never below 5."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 20.0))


def _until(ctx, read, done, what, cap_s=120.0):
    """Read every 2 s until ``done(value)``; raise with the last value when the wait runs out."""
    end = time.monotonic() + _budget(ctx, cap_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached; last read {value!r}")
        time.sleep(2)


def _ask(ctx, url, key, via_index):
    resp = requests.post(url, json={"query": QUERY, "variables": {"v": via_index}},
                         headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify)
    return resp.status_code, (resp.json() if resp.content else {})


def _settling(body):
    return any(any(m in (e.get("message") or "") for m in PROPAGATING)
               for e in body.get("errors") or [])


def _books(body):
    shelf = (body.get("data") or {}).get("projected") or {}
    return sorted(shelf.get("books") or [], key=lambda b: b.get("isbn") or "")


def _drop_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JS Scan request selecting ALL_PROJECTED_ATTRIBUTES with no index is refused, while the same
    request naming a keys-only index returns each item with only the projected attributes.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-scan.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    label = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-scanproj-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=label,
        AttributeDefinitions=[{"AttributeName": "isbn", "AttributeType": "S"},
                              {"AttributeName": "shelf", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "isbn", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": INDEX, "KeySchema": [{"AttributeName": "shelf", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"}}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_undo(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    _until(ctx, lambda: ddb.describe_table(TableName=table)["Table"],
           lambda t: t["TableStatus"] == "ACTIVE"
           and all(g["IndexStatus"] == "ACTIVE" for g in t["GlobalSecondaryIndexes"]),
           "the table and its index becoming ACTIVE", cap_s=300.0)

    role = ctx.unique_name("sim2real-xsvc-scanproj-")
    role_arn = iam.create_role(
        RoleName=role, Tags=label,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="scan", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:Scan",
            "Resource": [table_arn, f"{table_arn}/index/{INDEX}"]}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-scanproj-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    state = _until(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                   lambda s: s in ("SUCCESS", "FAILED"), "schema creation")
    assert state == "SUCCESS", f"schema creation ended {state!r}"

    appsync.create_data_source(apiId=api_id, name="Library", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="projected",
                            dataSourceName="Library", code=RESOLVER.replace("@@INDEX@@", INDEX),
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    for isbn, shelf in (("isbn-100", "fiction"), ("isbn-200", "travel")):
        ddb.put_item(TableName=table, Item={"isbn": {"S": isbn}, "shelf": {"S": shelf},
                                            "blurb": {"S": f"about {isbn}"}})

    # The index fills asynchronously and the role reaches AppSync only after IAM propagates, so
    # the indexed scan is read until it returns both items with only the projected attributes.
    want = [{"isbn": "isbn-100", "shelf": "fiction", "blurb": None},
            {"isbn": "isbn-200", "shelf": "travel", "blurb": None}]
    streak = []

    def _indexed():
        status, body = _ask(ctx, url, key, True)
        streak.append(status == 200 and not body.get("errors") and _books(body) == want)
        return streak[-3:], status, body

    _, status, body = _until(ctx, _indexed, lambda r: r[0] == [True, True, True],
                             "three indexed scans returning the two projected items", cap_s=180.0)

    deadline = time.monotonic() + _budget(ctx, 60.0)
    for attempt in range(10):
        status, body = _ask(ctx, url, key, False)
        if not _settling(body) or time.monotonic() > deadline:
            break
        time.sleep(min(2.0 ** attempt, 8.0))
    assert status == 200, f"the table scan answered HTTP {status}: {body!r}"
    errors = body.get("errors") or []
    assert len(errors) == 1, f"the table scan must carry exactly one error: {body!r}"
    message = re.sub(r"Request ID: [A-Za-z0-9-]+", "Request ID: <id>",
                     errors[0].get("message") or "")
    got = (errors[0].get("errorType"), message)
    expected = (
        "DynamoDB:DynamoDbException",
        "1 validation error detected: ALL_PROJECTED_ATTRIBUTES can be used only when Querying "
        "using an IndexName (Service: DynamoDb, Status Code: 400, Request ID: <id>) "
        "(SDK Attempt Count: 1)",
    )
    assert got == expected, f"the table scan was refused with {got!r}, expected {expected!r}"
    assert (body.get("data") or {}).get("projected") is None, (
        f"the refused scan still returned items: {body.get('data')!r}")

    status, body = _ask(ctx, url, key, True)
    assert status == 200 and not body.get("errors") and _books(body) == want, (
        f"after the refusal the indexed scan answered {status}: {body!r}, expected books {want!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

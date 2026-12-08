"""js-index-query-with-consistent-read-rejected-base-query-served."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-index-query-with-consistent-read-rejected-base-query-served"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

SDL = """
type Parcel { tracking: ID! depot: String weight: Int }
type Query {
  byDepot(depot: String!, strong: Boolean!): [Parcel]
  byTracking(tracking: ID!): [Parcel]
}
schema { query: Query }
"""

# strong decides whether the index Query asks for a consistent read.
DEPOT_CODE = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const req = {
    operation: 'Query',
    index: 'depot-index',
    query: {
      expression: 'depot = :d',
      expressionValues: util.dynamodb.toMapValues({ ':d': ctx.args.depot }),
    },
  };
  if (ctx.args.strong) { req.consistentRead = true; }
  return req;
}

export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result.items;
}
"""

TRACKING_CODE = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: 'Query',
    query: {
      expression: 'tracking = :t',
      expressionValues: util.dynamodb.toMapValues({ ':t': ctx.args.tracking }),
    },
    consistentRead: true,
  };
}

export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result.items;
}
"""

DEPOT_Q = ("query D($depot: String!, $strong: Boolean!) "
           "{ byDepot(depot: $depot, strong: $strong) { tracking depot weight } }")
TRACKING_Q = "query T($t: ID!) { byTracking(tracking: $t) { tracking depot weight } }"

DDB_SUFFIX = " (Service: DynamoDb, Status Code: 400, Request ID: "


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _until(ctx, cap_s):
    left = ctx.time_left()
    span = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    return time.monotonic() + span


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        loose = ssl.create_default_context()
        loose.check_hostname = False
        loose.verify_mode = ssl.CERT_NONE
        return loose
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _gql(ctx, url, api_key, query, variables):
    """One API-key GraphQL POST; the decoded body, or the HTTP status and text on an HTTP error."""
    data = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "content-type": "application/json", "x-api-key": api_key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return {"http_status": exc.code, "text": exc.read().decode(errors="replace")[:400]}


def _role_not_ready(body):
    words = " ".join(str(e.get("message", "")) for e in body.get("errors") or [])
    return ("assume role" in words or "not authorized to perform" in words
            or "security token" in words)


def _first_call(ctx, url, api_key, query, variables):
    """The first request through the fresh data source role, retried while that role propagates."""
    end = _until(ctx, 120.0)
    pause = 2.0
    body = {}
    for _ in range(10):
        body = _gql(ctx, url, api_key, query, variables)
        if not _role_not_ready(body) or time.monotonic() >= end:
            return body
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    return body


def _index_sees(ctx, url, api_key, depot, want):
    """Poll the eventual index Query until it returns ``want``; the index fills asynchronously."""
    end = _until(ctx, 90.0)
    while True:
        body = _gql(ctx, url, api_key, DEPOT_Q, {"depot": depot, "strong": False})
        if body == {"data": {"byDepot": want}}:
            return body
        assert time.monotonic() < end, f"the index Query never returned {want!r}; last {body!r}"
        time.sleep(1)


def _one_error(body):
    """(errorType, message) of the only GraphQL error; a body without exactly one raises."""
    errors = body.get("errors")
    assert isinstance(errors, list) and len(errors) == 1, (
        f"expected exactly one GraphQL error, got {body!r}")
    return errors[0].get("errorType"), errors[0].get("message")


def _dynamodb_text(message):
    """The DynamoDB text of a forwarded refusal, ahead of its service and request-id suffix."""
    head, sep, tail = (message or "").partition(DDB_SUFFIX)
    request_id, closed, _ = tail.partition(")")
    assert sep and closed and request_id.isalnum(), (
        f"the refusal did not carry DynamoDB's service suffix: {message!r}")
    return head


def _schema(ctx, appsync, api_id):
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    end = _until(ctx, 120.0)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE", "FAILED"):
            break
        assert time.monotonic() < end, f"schema creation did not finish: {status!r}"
        time.sleep(2)
    assert status["status"] in ("SUCCESS", "ACTIVE"), f"schema creation ended as {status!r}"


def _stack(ctx, appsync, ddb, iam):
    """A table with a depot GSI, a Query-only role on it, and an API-key API over both keys."""
    table = ctx.unique_name("sim2real-xsvc-parcel-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "tracking", "AttributeType": "S"},
                              {"AttributeName": "depot", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "tracking", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": "depot-index",
            "KeySchema": [{"AttributeName": "depot", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "ALL"}}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-parcelds-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="parcel-queries", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:Query",
            "Resource": [table_arn, f"{table_arn}/index/depot-index"]}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="parcel-queries"),
        "NoSuchEntity"))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-parcelapi-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})
    api_id = api["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    _schema(ctx, appsync, api_id)
    appsync.create_data_source(apiId=api_id, name="parcels", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, code in (("byDepot", DEPOT_CODE), ("byTracking", TRACKING_CODE)):
        appsync.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                                dataSourceName="parcels", runtime=RUNTIME, code=code)
    url = ctx.endpoint_url(api["graphqlApi"]["uris"]["GRAPHQL"])
    return table, url, api_key


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JS Query resolver that sets consistentRead on a global secondary index is refused by
    DynamoDB, while the same index Query without it and a consistent base-table Query are served.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-query.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/GSI.html
    """
    appsync, ddb, iam = ctx.client("appsync"), ctx.client("dynamodb"), ctx.client("iam")
    table, url, api_key = _stack(ctx, appsync, ddb, iam)
    depot = "dp-" + table[-8:]
    ddb.put_item(TableName=table, Item={
        "tracking": {"S": "tr-1"}, "depot": {"S": depot}, "weight": {"N": "7"}})
    parcels = [{"tracking": "tr-1", "depot": depot, "weight": 7}]

    # Positive controls: a consistent base-table Query, and the index Query without consistentRead.
    body = _first_call(ctx, url, api_key, TRACKING_Q, {"t": "tr-1"})
    assert body == {"data": {"byTracking": parcels}}, (
        f"the consistent base-table Query answered {body!r}")
    _index_sees(ctx, url, api_key, depot, parcels)

    body = _gql(ctx, url, api_key, DEPOT_Q, {"depot": depot, "strong": True})
    err_type, message = _one_error(body)
    assert body.get("data") == {"byDepot": None}, f"the refused index Query returned {body!r}"
    got = (err_type, _dynamodb_text(message))
    want = ("DynamoDB:DynamoDbException",
            "Consistent reads are not supported on global secondary indexes")
    assert got == want, f"the consistent index Query was refused as {got!r}, expected {want!r}"

    # The refusal is per request: the index and the base table both still serve their reads.
    body = _gql(ctx, url, api_key, DEPOT_Q, {"depot": depot, "strong": False})
    assert body == {"data": {"byDepot": parcels}}, (
        f"after the refusal the eventual index Query answered {body!r}")
    body = _gql(ctx, url, api_key, TRACKING_Q, {"t": "tr-1"})
    assert body == {"data": {"byTracking": parcels}}, (
        f"after the refusal the consistent base-table Query answered {body!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""appsync-js-query-without-index-targets-base-key-and-index-condition-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-query-without-index-targets-base-key-and-index-condition-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

_INDEX = "byGenre"

_SCHEMA = """
schema { query: Query }
type Volume { volumeId: ID! genre: String title: String }
type Query { lookup(attr: String!, value: String!, viaIndex: Boolean!): [Volume] }
"""

_LOOKUP = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const { attr, value, viaIndex } = ctx.args;
  const req = {
    operation: 'Query',
    query: {
      expression: '#k = :k',
      expressionNames: { '#k': attr },
      expressionValues: util.dynamodb.toMapValues({ ':k': value }),
    },
  };
  if (viaIndex) {
    req.index = 'byGenre';
  }
  return req;
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.items;
}
"""

_QUERY = (
    "query L($attr: String!, $value: String!, $viaIndex: Boolean!) "
    "{ lookup(attr: $attr, value: $value, viaIndex: $viaIndex) { volumeId genre title } }"
)

# AppSync suffixes DynamoDB's message with the service, status and a per-call request id.
_SUFFIX = " (Service: DynamoDb, Status Code: 400, Request ID: "


def _undo(fn, *gone_codes):
    """A cleanup that deletes with ``fn`` and treats only ``gone_codes`` as already deleted."""

    def call():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _poll(ctx, read, ok, label, cap_s=150.0):
    """Repeat ``read()`` until ``ok`` accepts it, bounded by the check's remaining time."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 20.0))
    stop = time.monotonic() + budget
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached in {budget:.0f}s, last saw {got!r}")
        time.sleep(2)


def _ssl_context(ctx):
    verify = ctx.http_verify
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    tls = ssl.create_default_context()
    if verify is False:
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
    return tls


def _graphql(ctx, url, key, variables):
    """POST one GraphQL request with the API key; return (HTTP status, parsed body)."""
    payload = json.dumps({"query": _QUERY, "variables": variables}).encode()
    req = urllib.request.Request(url, data=payload, method="POST",
                                 headers={"content-type": "application/json", "x-api-key": key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _role_not_ready(reply):
    """AppSync reports these while the data source role it was just given is not assumable yet."""
    for err in reply[1].get("errors") or []:
        text = str(err.get("message", ""))
        if text.startswith("Unable to assume role") or "security token included" in text:
            return True
    return False


def _ids(reply):
    status, body = reply
    assert status == 200 and not body.get("errors"), f"lookup failed: HTTP {status} {body!r}"
    return sorted(v["volumeId"] for v in body["data"]["lookup"])


def _refusal(reply):
    status, body = reply
    assert status == 200, f"a refused lookup answered HTTP {status}: {body!r}"
    errors = body.get("errors") or []
    assert len(errors) == 1, f"expected exactly one field error, got {body!r}"
    head, sep, _rid = str(errors[0].get("message")).partition(_SUFFIX)
    return body.get("data"), errors[0].get("errorType"), head, bool(sep), errors[0].get("path")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JS Query with `index` runs on that index; without it, on the table's primary key, so a
    condition naming the other key schema is refused by DynamoDB for the missing key element.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-resolver-reference-dynamodb.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    label = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-volumes-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "volumeId", "AttributeType": "S"},
                              {"AttributeName": "genre", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "volumeId", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [{"AttributeName": "genre", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "ALL"},
        }],
        Tags=label,
    )
    ctx.on_cleanup(_undo(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    desc = _poll(ctx, lambda: ddb.describe_table(TableName=table)["Table"],
                 lambda t: t["TableStatus"] == "ACTIVE"
                 and all(g["IndexStatus"] == "ACTIVE" for g in t["GlobalSecondaryIndexes"]),
                 "table and index ACTIVE")
    table_arn = desc["TableArn"]

    tag = table[-6:]
    volumes = {f"atlas-a-{tag}": "atlas", f"atlas-b-{tag}": "atlas", f"folio-c-{tag}": "folio"}
    for vid, genre in volumes.items():
        ddb.put_item(TableName=table, Item={"volumeId": {"S": vid}, "genre": {"S": genre},
                                            "title": {"S": f"{genre} {vid[-1]}"}})

    role = ctx.unique_name("sim2real-xsvc-volq-")
    iam.create_role(
        RoleName=role, Tags=label,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="query-volumes", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:Query",
            "Resource": [table_arn, f"{table_arn}/index/*"]}]}))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role, PolicyName="query-volumes"),
                         "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-volq-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})
    api = api["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    schema = _poll(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                   lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert schema["status"] == "SUCCESS", f"schema creation ended as {schema!r}"
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))

    appsync.create_data_source(apiId=api_id, name="volumes", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="lookup",
                            dataSourceName="volumes", code=_LOOKUP,
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    def ask(attr, value, via_index):
        return _poll(ctx, lambda: _graphql(ctx, url, key, {"attr": attr, "value": value,
                                                           "viaIndex": via_index}),
                     lambda r: not _role_not_ready(r), "the data source role becoming usable")

    atlas = sorted(v for v, g in volumes.items() if g == "atlas")
    # The index is eventually consistent with the writes above, so read it until both appear.
    via_index = _poll(ctx, lambda: _ids(ask("genre", "atlas", True)), lambda ids: ids == atlas,
                      "the genre index serving both atlas volumes")
    assert via_index == atlas, f"the index query returned {via_index!r}, expected {atlas!r}"

    folio = f"folio-c-{tag}"
    by_base = _ids(ask("volumeId", folio, False))
    assert by_base == [folio], f"the query without an index returned {by_base!r}, not [{folio!r}]"

    got = _refusal(ask("genre", "atlas", False))
    assert got == (
        {"lookup": None}, "DynamoDB:DynamoDbException",
        "Query condition missed key schema element: volumeId", True, ["lookup"],
    ), f"a genre condition without an index was answered {got!r}"

    got = _refusal(ask("volumeId", folio, True))
    assert got == (
        {"lookup": None}, "DynamoDB:DynamoDbException",
        "Query condition missed key schema element: genre", True, ["lookup"],
    ), f"a primary-key condition on the genre index was answered {got!r}"

    stored = ddb.scan(TableName=table, ConsistentRead=True)["Items"]
    assert sorted(i["volumeId"]["S"] for i in stored) == sorted(volumes), (
        f"the table holds {sorted(i['volumeId']['S'] for i in stored)!r} after the lookups"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

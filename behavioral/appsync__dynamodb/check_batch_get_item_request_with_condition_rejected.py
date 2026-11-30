"""batch-get-item-request-with-condition-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-item-request-with-condition-rejected"
GROUP = "batch-operations"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
schema { query: Query }
type Shelf { code: ID! label: String }
type Query {
  shelves(first: ID!, second: ID!): [Shelf]
  guardedShelves(first: ID!, second: ID!): [Shelf]
}
"""

# A BatchGetItem request object for two keys of one table; __EXTRA__ adds fields beside `tables`.
CODE = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const tables = {};
  tables['__TABLE__'] = {
    keys: [util.dynamodb.toMapValues({ code: ctx.args.first }),
           util.dynamodb.toMapValues({ code: ctx.args.second })],
    consistentRead: true,
  };
  return { operation: 'BatchGetItem', tables__EXTRA__ };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.data['__TABLE__'];
}
"""

GUARD = ", condition: { expression: 'attribute_exists(#c)', expressionNames: { '#c': 'code' } }"

PLAIN = "query P($a: ID!, $b: ID!) { shelves(first: $a, second: $b) { code label } }"
GUARDED = "query G($a: ID!, $b: ID!) { guardedShelves(first: $a, second: $b) { code label } }"


def _undo(fn, *gone_codes):
    """A cleanup that tolerates only the resource's own not-found codes and raises on anything else."""

    def cleanup():
        try:
            fn()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return cleanup


def _budget(ctx, cap):
    """Seconds a wait may take: ``cap``, never past the check's remaining time, never under 5 s."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 20.0))


def _poll(ctx, read, done, what, cap=120.0):
    """Read every 2 s until ``done(read())`` holds; raise naming the last read when time runs out."""
    end = time.monotonic() + _budget(ctx, cap)
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() >= end:
            raise AssertionError(f"{what} did not happen in time; last read {seen!r}")
        time.sleep(2)


def _ssl_context(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _send(ctx, url, key, document, variables):
    """POST one GraphQL document with the API key; the decoded body."""
    payload = json.dumps({"query": document, "variables": variables}).encode()
    req = urllib.request.Request(
        url, data=payload, method="POST",
        headers={"content-type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx)) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as err:
        return {"status": err.code, **json.loads(err.read() or b"{}")}


def _role_pending(answer):
    """True while AppSync cannot yet use the data source role created moments ago."""
    text = json.dumps(answer.get("errors") or [])
    return "assume" in text.lower() or "not authorized to perform" in text


def _send_once_role_ready(ctx, url, key, document, variables):
    """The first data-plane call, resent with backoff only while the new role propagates."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    answer = {}
    for attempt in range(10):
        answer = _send(ctx, url, key, document, variables)
        if not _role_pending(answer) or time.monotonic() > deadline:
            return answer
        time.sleep(min(2 * 2 ** attempt, 15))
    return answer


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A BatchGetItem resolver reads both stored rows, but the same request carrying a condition
    is refused as an unsupported element, as BatchGetItem takes no condition, and returns no row.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-batch-get-item.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-shelves-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "code", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "code", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_undo(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    first, second = ctx.unique_name("shelf-a-"), ctx.unique_name("shelf-b-")
    for code, label in ((first, "upper"), (second, "lower")):
        ddb.put_item(TableName=table, Item={"code": {"S": code}, "label": {"S": label}})

    role = ctx.unique_name("sim2real-xsvc-shelves-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="batch-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:BatchGetItem"], "Resource": table_arn}]}))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role, PolicyName="batch-read"),
                         "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-shelves-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    status = _poll(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                   lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert status["status"] == "SUCCESS", f"the schema did not become active: {status!r}"

    appsync.create_data_source(
        apiId=api_id, name="shelves", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(_undo(lambda: appsync.delete_data_source(apiId=api_id, name="shelves"),
                         "NotFoundException"))
    for field, extra in (("shelves", ""), ("guardedShelves", GUARD)):
        appsync.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field, dataSourceName="shelves",
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
            code=CODE.replace("__TABLE__", table).replace("__EXTRA__", extra),
        )
        ctx.on_cleanup(_undo(lambda f=field: appsync.delete_resolver(
            apiId=api_id, typeName="Query", fieldName=f), "NotFoundException"))
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    plain = _send_once_role_ready(ctx, url, key, PLAIN, {"a": first, "b": second})
    assert not plain.get("errors"), f"the BatchGetItem without a condition answered errors: {plain!r}"
    assert plain["data"]["shelves"] == [{"code": first, "label": "upper"},
                                        {"code": second, "label": "lower"}], (
        f"the BatchGetItem without a condition returned {plain['data']!r}"
    )

    guarded = _send(ctx, url, key, GUARDED, {"a": first, "b": second})
    errors = guarded.get("errors") or []
    assert len(errors) == 1 and guarded.get("data", {}).get("guardedShelves") is None, (
        f"the BatchGetItem carrying a condition was not refused once: {guarded!r}"
    )
    got = (errors[0].get("errorType"), errors[0].get("message"))
    assert got == ("Code", "Unsupported element '$[condition]'."), f"the BatchGetItem carrying a condition answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

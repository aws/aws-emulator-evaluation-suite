"""scan-resolver-filter-missing-expression-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scan-resolver-filter-missing-expression-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Fruit { name: ID! shade: String }
type FruitList { items: [Fruit] scannedCount: Int }
type Query { filtered: FruitList unfiltered: FruitList }
schema { query: Query }
"""

# Both handlers send the same names and values; only the second drops `expression`.
WITH_EXPRESSION = """export function request(ctx) {
  return {
    operation: 'Scan',
    consistentRead: true,
    filter: {
      expression: '#s = :want',
      expressionNames: { '#s': 'shade' },
      expressionValues: { ':want': { S: 'green' } },
    },
  };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

WITHOUT_EXPRESSION = """export function request(ctx) {
  return {
    operation: 'Scan',
    consistentRead: true,
    filter: {
      expressionNames: { '#s': 'shade' },
      expressionValues: { ':want': { S: 'green' } },
    },
  };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

FRUIT = {"apple": "green", "lime": "green", "plum": "purple", "cherry": "red"}
JS = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}


def _tls(verify):
    """An SSL context for ``ctx.http_verify``: a CA bundle path, verify, or not verify."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, done, what, cap_s=180.0):
    """Re-read until ``done`` holds, bounded by the check's remaining time; raise quoting the last read."""
    left = ctx.time_left()
    budget = max(15.0, min(cap_s, (left if left is not None else cap_s) - 45.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _ask(ctx, url, api_key, query):
    """One GraphQL POST with the API key; the decoded body, or the HTTP status and raw text."""
    body = json.dumps({"query": query}).encode()
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "x-api-key": api_key})
    tls = _tls(ctx.http_verify)
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        return {"httpStatus": exc.code, "raw": exc.read().decode("utf-8", "replace")}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Scan resolver whose filter omits `expression` is refused with no items returned, while the
    same filter carrying its expression returns exactly the matching items stored in DynamoDB.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-filter.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-fexpr-")
    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     KeySchema=[{"AttributeName": "name", "KeyType": "HASH"}],
                     AttributeDefinitions=[{"AttributeName": "name", "AttributeType": "S"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    table_arn = _until(ctx, lambda: ddb.describe_table(TableName=table)["Table"],
                       lambda t: t["TableStatus"] == "ACTIVE", "table becoming ACTIVE")["TableArn"]
    for name, shade in FRUIT.items():
        ddb.put_item(TableName=table, Item={"name": {"S": name}, "shade": {"S": shade}})

    role = ctx.unique_name("sim2real-xsvc-fexpr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def remove_role():
        try:
            iam.delete_role_policy(RoleName=role, PolicyName="scan-table")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_teardown(remove_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="scan-table", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:Scan"], "Resource": table_arn}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-fexpr-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    schema = _until(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                    lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation finishing")
    assert schema["status"] == "SUCCESS", f"schema creation ended as {schema!r}"
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.create_data_source(apiId=api_id, name="fruit", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="filtered",
                            dataSourceName="fruit", runtime=JS, code=WITH_EXPRESSION)
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="unfiltered",
                            dataSourceName="fruit", runtime=JS, code=WITHOUT_EXPRESSION)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # The control repeats only until the new role can be assumed by the data source.
    good = _until(ctx, lambda: _ask(ctx, url, api_key, "{ filtered { items { name shade } } }"),
                  lambda r: (r.get("data") or {}).get("filtered") is not None,
                  "the filter with an expression answering")
    got = sorted(item["name"] for item in good["data"]["filtered"]["items"])
    want = sorted(n for n, s in FRUIT.items() if s == "green")
    assert got == want, f"the filter with an expression returned {got!r}, expected {want!r}"
    assert "errors" not in good, f"the filter with an expression also reported {good['errors']!r}"

    bad = _ask(ctx, url, api_key, "{ unfiltered { items { name shade } } }")
    assert bad.get("data") == {"unfiltered": None}, (
        f"the filter without an expression still produced data: {bad!r}"
    )
    errors = bad.get("errors") or []
    assert len(errors) == 1, f"expected one error for the missing expression, got {bad!r}"
    refusal = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    assert refusal == ("Code", "Expression block '$[filter]' requires an expression",
                       ["unfiltered"]), f"the missing expression was refused as {refusal!r}"

    pages = ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True)
    kept = {i["name"]["S"]: i["shade"]["S"] for page in pages for i in page["Items"]}
    assert kept == FRUIT, f"the table holds {kept!r} after the refused scan, expected {FRUIT!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

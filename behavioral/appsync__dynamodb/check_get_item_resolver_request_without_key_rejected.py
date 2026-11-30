"""get-item-resolver-request-without-key-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-item-resolver-request-without-key-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Book { isbn: ID! title: String }
type Query { book(isbn: ID): Book }
schema { query: Query }
"""

# The key is attached only when the caller supplies an isbn; everything else is identical.
LOOKUP = """export function request(ctx) {
  const req = { operation: 'GetItem', consistentRead: true };
  if (ctx.args.isbn) {
    req.key = { isbn: { S: ctx.args.isbn } };
  }
  return req;
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

SHELF = {"isbn-100": "Tide Tables", "isbn-200": "Moss and Lichen"}
JS = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}


def _teardown(undo, *not_found):
    """Return a cleanup that raises on any failure other than the listed not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await(ctx, read, done, what, cap_s=180.0):
    """Poll ``read`` until ``done``; bounded by what is left of the check's budget, with a floor."""
    left = ctx.time_left()
    budget = max(15.0, min(cap_s, (left if left is not None else cap_s) - 45.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen after {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _tls(verify):
    """An SSL context for ``ctx.http_verify``: a CA bundle path, verify, or not verify."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _gql(ctx, url, api_key, query):
    """POST one GraphQL document authorised by ``api_key``; the reply as JSON."""
    req = urllib.request.Request(
        url, data=json.dumps({"query": query}).encode(), method="POST",
        headers={"Content-Type": "application/json", "x-api-key": api_key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        return {"httpStatus": exc.code, "raw": exc.read().decode("utf-8", "replace")}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A GetItem resolver request with no key is refused and returns no item, while the same
    resolver given a key reads that item from DynamoDB and a missing key value reads as null.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-getitem.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-nokey-")
    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     KeySchema=[{"AttributeName": "isbn", "KeyType": "HASH"}],
                     AttributeDefinitions=[{"AttributeName": "isbn", "AttributeType": "S"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    table_arn = _await(ctx, lambda: ddb.describe_table(TableName=table)["Table"],
                       lambda t: t["TableStatus"] == "ACTIVE", "an ACTIVE table")["TableArn"]
    for isbn, title in SHELF.items():
        ddb.put_item(TableName=table, Item={"isbn": {"S": isbn}, "title": {"S": title}})

    role = ctx.unique_name("sim2real-xsvc-nokey-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def drop_role():
        try:
            iam.delete_role_policy(RoleName=role, PolicyName="get-book")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_teardown(drop_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="get-book", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:GetItem"], "Resource": table_arn}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-nokey-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    status = _await(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                    lambda s: s["status"] in ("SUCCESS", "FAILED"), "the schema settling")
    assert status["status"] == "SUCCESS", f"schema creation ended as {status!r}"
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.create_data_source(apiId=api_id, name="shelf", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="book",
                            dataSourceName="shelf", runtime=JS, code=LOOKUP)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # Only this first keyed read repeats, until the data source's new role takes effect.
    hit = _await(ctx, lambda: _gql(ctx, url, api_key, '{ book(isbn: "isbn-200") { isbn title } }'),
                 lambda r: (r.get("data") or {}).get("book") is not None, "the keyed read")
    assert hit == {"data": {"book": {"isbn": "isbn-200", "title": "Moss and Lichen"}}}, (
        f"the keyed read returned {hit!r}"
    )
    miss = _gql(ctx, url, api_key, '{ book(isbn: "isbn-999") { isbn title } }')
    assert miss == {"data": {"book": None}}, f"a key with no item returned {miss!r}"

    refused = _gql(ctx, url, api_key, "{ book { isbn title } }")
    assert refused.get("data") == {"book": None}, f"a GetItem with no key returned data: {refused!r}"
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected one error for the keyless GetItem, got {refused!r}"
    seen = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    assert seen == ("Code", "GetItem requires a key to be provided.", ["book"]), (
        f"the keyless GetItem was refused as {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

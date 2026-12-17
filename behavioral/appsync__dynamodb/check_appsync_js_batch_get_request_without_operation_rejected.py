"""appsync-js-batch-get-request-without-operation-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from typing import Any

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-batch-get-request-without-operation-rejected"
GROUP = "js-dynamodb-batch"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query {
  lookup(codes: [String!]!): [String]
  lookupUnnamed(codes: [String!]!): [String]
}
schema { query: Query }
"""

NAMED = """import { util } from '@aws-appsync/utils';

const SHELF = '%SHELF%';

export function request(ctx) {
  const keys = ctx.args.codes.map((code) => util.dynamodb.toMapValues({ code: code }));
  const tables = {};
  tables[SHELF] = { keys: keys, consistentRead: true };
  return { operation: 'BatchGetItem', tables: tables };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.data[SHELF].map((item) => (item ? item.label : null));
}
"""

# The same BatchGetItem request object with its required operation field left out.
UNNAMED = """import { util } from '@aws-appsync/utils';

const SHELF = '%SHELF%';

export function request(ctx) {
  const keys = ctx.args.codes.map((code) => util.dynamodb.toMapValues({ code: code }));
  const tables = {};
  tables[SHELF] = { keys: keys, consistentRead: true };
  return { tables: tables };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.data[SHELF].map((item) => (item ? item.label : null));
}
"""
MISSING_OPERATION = "Value for field '$[operation]' not found."


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx: Any) -> None:
    """A JS BatchGetItem request object must name its operation: without it the query is refused
    with no data, while the same object naming BatchGetItem returns each item in key order.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-batch-get-item.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    shelf, shelf_arn = _shelf_table(ctx, ddb)
    role_arn = _reader_role(ctx, iam, shelf_arn)
    api_id, endpoint = _api(ctx, appsync)
    appsync.create_data_source(apiId=api_id, name="shelf", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": shelf, "awsRegion": ctx.region})
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="shelf"),
                             "NotFoundException"))
    _query_field(ctx, appsync, api_id, "lookup", NAMED.replace("%SHELF%", shelf))
    _query_field(ctx, appsync, api_id, "lookupUnnamed", UNNAMED.replace("%SHELF%", shelf))

    first, absent, second = (ctx.unique_name(p) for p in ("first-", "absent-", "second-"))
    for code in (first, second):
        ddb.put_item(TableName=shelf, Item={"code": {"S": code}, "label": {"S": f"label {code}"}})
    codes = [second, absent, first]

    found = _authorized(ctx, endpoint, "query L($c: [String!]!) { lookup(codes: $c) }", {"c": codes})
    assert not found.get("errors"), f"the BatchGetItem request naming its operation answered {found!r}"
    want = [f"label {second}", None, f"label {first}"]
    assert found["data"]["lookup"] == want, f"BatchGetItem returned {found['data']!r}, expected {want!r}"

    refused = _post(ctx, endpoint, "query L($c: [String!]!) { lookupUnnamed(codes: $c) }", {"c": codes})
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"a BatchGetItem request without an operation was not refused once: {refused!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    assert got == ('Code', MISSING_OPERATION), f"a BatchGetItem request without an operation answered {got!r}"
    assert (refused.get("data") or {}).get("lookupUnnamed") is None, (
        f"the refused request still answered data {refused.get('data')!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shelf_table(ctx: Any, ddb: Any) -> tuple[str, str]:
    """An on-demand table keyed by the string ``code``."""
    name = ctx.unique_name("sim2real-xsvc-bget-")
    desc = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "code", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "code", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name, desc["TableArn"]


def _reader_role(ctx: Any, iam: Any, table_arn: str) -> str:
    """A role AppSync assumes that may only BatchGetItem on the one table."""
    name = ctx.unique_name("sim2real-xsvc-bget-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["dynamodb:BatchGetItem"], "Resource": table_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="lookup", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="lookup"),
                             "NoSuchEntity"))
    return arn


def _api(ctx: Any, appsync: Any) -> tuple[str, str]:
    """An AWS_IAM GraphQL API whose schema build has finished."""
    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-bget-api-"),
                                     authenticationType="AWS_IAM", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    status: dict[str, Any] = {}
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            return api_id, api["uris"]["GRAPHQL"]
        assert status["status"] != "FAILED", f"schema build failed: {status.get('details')!r}"
        time.sleep(2)
    raise AssertionError(f"schema build did not finish: {status!r}")


def _query_field(ctx: Any, appsync: Any, api_id: str, field: str, code: str) -> None:
    """An APPSYNC_JS unit resolver for Query.``field`` on the shelf data source."""
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                            dataSourceName="shelf", kind="UNIT",
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=code)
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName=field),
        "NotFoundException"))


def _post(ctx: Any, endpoint: str, query: str, variables: dict[str, Any]) -> dict[str, Any]:
    """One SigV4-signed GraphQL POST to the published endpoint, its JSON answer."""
    url = ctx.endpoint_url(endpoint)
    body = json.dumps({"query": query, "variables": variables})
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    signed = AWSRequest(method="POST", url=url, data=body, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(signed)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    req = urllib.request.Request(url, data=body.encode(), method="POST", headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return {"httpStatus": exc.code, **json.loads(exc.read() or b"{}")}


def _authorized(ctx: Any, endpoint: str, query: str, variables: dict[str, Any]) -> dict[str, Any]:
    """The request, sent again while the new role is not yet assumable or authorized."""
    answer: dict[str, Any] = {}
    for attempt in range(8):
        answer = _post(ctx, endpoint, query, variables)
        kinds = {e.get("errorType") for e in answer.get("errors") or []}
        if not kinds & {"Unauthorized", "DynamoDB:AccessDeniedException"}:
            return answer
        time.sleep(min(2 * 2 ** attempt, 15))
    return answer


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

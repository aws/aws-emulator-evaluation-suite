"""appsync-vtl-query-projection-with-select-all-attributes-rejected."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-query-projection-with-select-all-attributes-rejected"
GROUP = "appsync-dynamodb-vtl"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """
type Entry { grp: String! sk: String! title: String body: String }
type Listing { items: [Entry] }
type Query { full: Listing  picked: Listing  conflicting: Listing }
schema { query: Query }
"""
_KEY = {"expression": "grp = :g", "expressionValues": {":g": {"S": "shelf"}}}
# Each field sends the same Query; only select and projection differ between them.
TEMPLATES = {
    "full": {"version": "2018-05-29", "operation": "Query", "query": _KEY,
             "consistentRead": True},
    "picked": {"version": "2018-05-29", "operation": "Query", "query": _KEY,
               "consistentRead": True, "select": "SPECIFIC_ATTRIBUTES",
               "projection": {"expression": "grp, sk, title"}},
    "conflicting": {"version": "2018-05-29", "operation": "Query", "query": _KEY,
                    "consistentRead": True, "select": "ALL_ATTRIBUTES",
                    "projection": {"expression": "grp, sk, title"}},
}
RESPONSE = """#if($ctx.error)
$util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)"""
STORED = {"a": ("Alpha", "alpha body"), "b": ("Beta", "beta body")}


def _within(ctx, cap_s: float) -> float:
    """``cap_s``, shortened to what the check has left."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 30.0))


def _until(ctx, read, ok, what: str, cap_s: float):
    """Repeat ``read`` until ``ok`` accepts it; raise with the last value once the time is up."""
    stop = time.monotonic() + _within(ctx, cap_s)
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"gave up waiting for {what}; last saw {seen!r}")
        time.sleep(2.0)


def _undo(fn, *absent: str):
    """Cleanup for ``fn``: a not-found code in ``absent`` means done, any other error raises."""
    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise
    return go


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120})


def _remove_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _ask(ctx, url: str, field: str) -> dict:
    """POST a SigV4-signed query for ``field`` to the GraphQL endpoint the API published."""
    target, extra = ctx.endpoint_route(url)
    doc = json.dumps({"query": f"{{ {field} {{ items {{ grp sk title body }} }} }}"})
    creds = ctx.client("appsync")._request_signer._credentials.get_frozen_credentials()
    signed = AWSRequest(method="POST", url=target, data=doc,
                        headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(signed)
    resp = requests.post(target, data=doc, headers={**dict(signed.headers), **extra},
                         verify=ctx.http_verify, timeout=30)
    assert resp.status_code == 200, (
        f"querying {field} answered HTTP {resp.status_code}: {resp.text[:300]!r}")
    return resp.json()


def _past_iam(reply: dict) -> bool:
    """False while the resolver's role is still refused by IAM, which settles once it propagates."""
    return not any("is not authorized to perform" in (e.get("message") or "")
                   for e in reply.get("errors") or [])


def _entries(reply: dict, field: str):
    """``{sk: (title, body)}`` for an error-free reply, else None."""
    if reply.get("errors"):
        return None
    listing = (reply.get("data") or {}).get(field) or {}
    return {e["sk"]: (e["title"], e["body"]) for e in listing.get("items") or []
            if e["grp"] == "shelf"}


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL Query template that pairs a projection with select ALL_ATTRIBUTES is refused by
    DynamoDB through the resolver, while the same projection with SPECIFIC_ATTRIBUTES returns only
    the projected attributes and the Query without either returns every attribute.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-projections.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-query.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-vtlproj-")
    role = ctx.unique_name("sim2real-xsvc-vtlproj-")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "grp", "AttributeType": "S"},
                              {"AttributeName": "sk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "grp", "KeyType": "HASH"},
                   {"AttributeName": "sk", "KeyType": "RANGE"}],
        Tags=marker)
    ctx.on_cleanup(_undo(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    table_arn = _until(ctx, lambda: ddb.describe_table(TableName=table)["Table"],
                       lambda t: t["TableStatus"] == "ACTIVE",
                       "the table to become ACTIVE", 180.0)["TableArn"]
    for sk, (title, body) in STORED.items():
        ddb.put_item(TableName=table, Item={"grp": {"S": "shelf"}, "sk": {"S": sk},
                                            "title": {"S": title}, "body": {"S": body}})

    iam.create_role(
        RoleName=role, Tags=marker,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))
    ctx.on_cleanup(_undo(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="query-table",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:Query"], "Resource": [table_arn]}]}))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    api = appsync.create_graphql_api(name=table, authenticationType="AWS_IAM",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    state = _until(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                   lambda s: s in ("SUCCESS", "FAILED"), "the schema to be created", 120.0)
    assert state == "SUCCESS", f"schema creation ended {state!r}, expected 'SUCCESS'"
    appsync.create_data_source(
        apiId=api_id, name="shelf", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, template in TEMPLATES.items():
        appsync.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                                dataSourceName="shelf",
                                requestMappingTemplate=json.dumps(template),
                                responseMappingTemplate=RESPONSE)
    url = api["uris"]["GRAPHQL"]

    # AppSync can use the role only after IAM propagates; the unprojected Query is read until
    # it returns both stored entries.
    _until(ctx, lambda: _ask(ctx, url, "full"), lambda r: _entries(r, "full") == STORED,
           "the unprojected Query to return both entries with every attribute", 180.0)

    narrowed = {sk: (title, None) for sk, (title, _) in STORED.items()}
    reply = _until(ctx, lambda: _ask(ctx, url, "picked"), _past_iam,
                   "the SPECIFIC_ATTRIBUTES resolver to be past IAM propagation", 120.0)
    assert _entries(reply, "picked") == narrowed, (
        f"the SPECIFIC_ATTRIBUTES Query answered {reply!r}, expected entries {narrowed!r}")

    reply = _until(ctx, lambda: _ask(ctx, url, "conflicting"), _past_iam,
                   "the ALL_ATTRIBUTES resolver to be past IAM propagation", 120.0)
    errors = reply.get("errors") or []
    assert len(errors) == 1, f"the ALL_ATTRIBUTES Query must carry exactly one error: {reply!r}"
    text = re.sub(r"Request ID: [A-Za-z0-9-]+", "Request ID: <id>",
                  errors[0].get("message") or "")
    # The SDK attempt count varies with retries, so only its presence is graded.
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    got = (errors[0].get("errorType"), text)
    want = (
        "DynamoDB:DynamoDbException",
        "1 validation error detected: Cannot specify the ProjectionExpression when choosing to "
        "get ALL_ATTRIBUTES (Service: DynamoDb, Status Code: 400, Request ID: <id>) "
        "(SDK Attempt Count: <n>)",
    )
    assert got == want, f"the ALL_ATTRIBUTES Query was refused with {got!r}, expected {want!r}"
    assert (reply.get("data") or {}).get("conflicting") is None, (
        f"the refused Query still resolved a listing: {reply.get('data')!r}")

    reply = _until(ctx, lambda: _ask(ctx, url, "picked"), _past_iam,
                   "the SPECIFIC_ATTRIBUTES resolver to answer again", 120.0)
    assert _entries(reply, "picked") == narrowed, (
        f"after the refusal the SPECIFIC_ATTRIBUTES Query answered {reply!r}, "
        f"expected entries {narrowed!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

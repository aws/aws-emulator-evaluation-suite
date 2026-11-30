"""scan-request-template-without-operation-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scan-request-template-without-operation-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

_SCHEMA = """
schema { query: Query }
type Shelf { id: ID! title: String }
type Query { shelves: [Shelf] shelvesUntyped: [Shelf] }
"""

_SCAN = '{"version": "2018-05-29", "operation": "Scan", "limit": 20, "consistentRead": true}'
# The legal Scan document above with only its operation field taken out.
_UNTYPED = '{"version": "2018-05-29", "limit": 20, "consistentRead": true}'
_LIST_ITEMS = (
    "#if($ctx.error)$util.error($ctx.error.message, $ctx.error.type)#end"
    "$util.toJson($ctx.result.items)"
)

_SHELVES = "query { shelves { id title } }"
_UNTYPED_DOC = "query { shelvesUntyped { id title } }"


def _drop(undo, *absent_codes):
    """Cleanup calling ``undo``; only the resource's own not-found codes are swallowed."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return go


def _await(ctx, read, done, what, cap_s=150.0):
    """Read every 2 s until ``done`` holds, within the check's remaining time; raise otherwise."""
    left = ctx.time_left()
    span = cap_s if left is None else max(2.0, min(cap_s, left - 10.0))
    deadline = time.monotonic() + span
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen in {span:.0f}s; last read {seen!r}")
        time.sleep(2)


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        open_ctx = ssl.create_default_context()
        open_ctx.check_hostname = False
        open_ctx.verify_mode = ssl.CERT_NONE
        return open_ctx
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _ask(ctx, url, key, document):
    """Send one GraphQL document authorised by the API key; return (status, decoded body)."""
    data = json.dumps({"query": document}).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"content-type": "application/json", "x-api-key": key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _still_propagating(answer):
    """True while the new role cannot be assumed or its policy has not reached DynamoDB yet."""
    return any(str(e.get("message", "")).startswith("Unable to assume role")
               or "is not authorized to perform" in str(e.get("message", ""))
               for e in answer[1].get("errors") or [])


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A DynamoDB request mapping template that omits its required operation field fails the
    field with a MappingTemplate error; adding operation Scan returns the items.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-scan.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    role = ctx.unique_name("sim2real-xsvc-shelf-")
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    table = ctx.unique_name("sim2real-xsvc-shelves-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    for shelf_id, title in (("s-1", "maps"), ("s-2", "atlases")):
        ddb.put_item(TableName=table, Item={"id": {"S": shelf_id}, "title": {"S": title}})

    iam.put_role_policy(RoleName=role, PolicyName="shelf-scan", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:Scan"], "Resource": table_arn}]}))
    ctx.on_cleanup(_drop(lambda: iam.delete_role_policy(RoleName=role, PolicyName="shelf-scan"),
                         "NoSuchEntity"))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-shelf-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_drop(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    schema = _await(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                    lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert schema["status"] == "SUCCESS", f"schema creation ended {schema!r}"

    appsync.create_data_source(
        apiId=api_id, name="Shelves", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    for field, template in (("shelves", _SCAN), ("shelvesUntyped", _UNTYPED)):
        appsync.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field, dataSourceName="Shelves",
            requestMappingTemplate=template, responseMappingTemplate=_LIST_ITEMS,
        )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    status, body = _await(ctx, lambda: _ask(ctx, url, key, _SHELVES),
                          lambda r: not _still_propagating(r), "the data source role taking effect")
    assert status == 200 and not body.get("errors"), f"the Scan resolver answered {status}: {body!r}"
    listed = sorted((s["id"], s["title"]) for s in body["data"]["shelves"])
    assert listed == [("s-1", "maps"), ("s-2", "atlases")], f"the Scan resolver returned {listed!r}"

    status, body = _ask(ctx, url, key, _UNTYPED_DOC)
    assert status == 200, f"the GraphQL request itself answered {status}: {body!r}"
    assert body.get("data") == {"shelvesUntyped": None}, (
        f"a template without operation still produced data: {body.get('data')!r}"
    )
    errors = body.get("errors") or []
    assert len(errors) == 1, f"expected one field error, got {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    want = ("MappingTemplate", "Value for field '$[operation]' not found.", ["shelvesUntyped"])
    assert got == want, f"the field error (errorType, message, path) is {got!r}, want {want!r}"

    appsync.update_resolver(
        apiId=api_id, typeName="Query", fieldName="shelvesUntyped", dataSourceName="Shelves",
        requestMappingTemplate=_SCAN, responseMappingTemplate=_LIST_ITEMS,
    )
    status, body = _await(ctx, lambda: _ask(ctx, url, key, _UNTYPED_DOC),
                          lambda r: r[0] == 200 and not r[1].get("errors"),
                          "the repaired resolver serving the field")
    fixed = sorted((s["id"], s["title"]) for s in body["data"]["shelvesUntyped"])
    assert fixed == listed, f"with operation Scan restored the field returned {fixed!r}, want {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

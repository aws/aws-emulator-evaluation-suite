"""appsync-vtl-scan-all-projected-attributes-without-index-rejected."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-scan-all-projected-attributes-without-index-rejected"
GROUP = "appsync-dynamodb-vtl"
SERVICES = ["appsync", "dynamodb"]

GSI = "tier-keys"
SCHEMA = """
type Row { pk: String! tier: String note: String }
type Page { items: [Row] }
type Query { whole: Page  tableProjected: Page  indexProjected: Page }
schema { query: Query }
"""
# The three VTL request templates differ only in select and index.
REQUESTS = {
    "whole": {"version": "2018-05-29", "operation": "Scan", "consistentRead": True},
    "tableProjected": {"version": "2018-05-29", "operation": "Scan",
                       "select": "ALL_PROJECTED_ATTRIBUTES"},
    "indexProjected": {"version": "2018-05-29", "operation": "Scan",
                       "select": "ALL_PROJECTED_ATTRIBUTES", "index": GSI},
}
RESPONSE = """#if($ctx.error)
$util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result)"""
SEEDED = {"r1": ("gold", "first note"), "r2": ("silver", "second note")}


def _left(ctx, cap_s: float) -> float:
    """A wait no longer than ``cap_s`` nor than the time the check has left."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 30.0))


def _wait_for(ctx, read, done, what: str, cap_s: float):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value at the deadline."""
    deadline = time.monotonic() + _left(ctx, cap_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2.0)


def _gone(undo, *missing: str):
    """A cleanup running ``undo``; only the named not-found codes count as already deleted."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120})


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _post(ctx, url: str, field: str) -> dict:
    """Send one SigV4-signed GraphQL query naming ``field`` to the endpoint AppSync published."""
    target, extra = ctx.endpoint_route(url)
    payload = json.dumps({"query": f"query {{ {field} {{ items {{ pk tier note }} }} }}"})
    frozen = ctx.client("appsync")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="POST", url=target, data=payload,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(frozen, "appsync", ctx.region).add_auth(req)
    reply = requests.post(target, data=payload, headers={**dict(req.headers), **extra},
                          verify=ctx.http_verify, timeout=30)
    assert reply.status_code == 200, (
        f"the {field} query answered HTTP {reply.status_code}: {reply.text[:300]!r}")
    return reply.json()


def _iam_settled(body: dict) -> bool:
    """False while IAM still refuses the resolver's role, which ends once the role propagates."""
    return not any("is not authorized to perform" in (e.get("message") or "")
                   for e in body.get("errors") or [])


def _rows(body: dict, field: str):
    """``{pk: (tier, note)}`` from a reply without errors, else None."""
    if body.get("errors"):
        return None
    page = (body.get("data") or {}).get(field) or {}
    return {r["pk"]: (r["tier"], r["note"]) for r in page.get("items") or []}


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL Scan template selecting ALL_PROJECTED_ATTRIBUTES without an index is refused by
    DynamoDB through the resolver, while the same template naming a keys-only index returns only
    the projected attributes and a plain table Scan returns every attribute.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-scan.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    table = ctx.unique_name("sim2real-xsvc-vtlscan-")
    role = ctx.unique_name("sim2real-xsvc-vtlscan-")
    label = [{"Key": "sim2real", "Value": CHECK}]

    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"},
                              {"AttributeName": "tier", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{"IndexName": GSI,
                                 "KeySchema": [{"AttributeName": "tier", "KeyType": "HASH"}],
                                 "Projection": {"ProjectionType": "KEYS_ONLY"}}],
        Tags=label)
    ctx.on_cleanup(_gone(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    described = _wait_for(
        ctx, lambda: ddb.describe_table(TableName=table)["Table"],
        lambda t: t["TableStatus"] == "ACTIVE"
        and all(i["IndexStatus"] == "ACTIVE" for i in t["GlobalSecondaryIndexes"]),
        "the table and its index to become ACTIVE", 300.0)
    table_arn = described["TableArn"]
    for pk, (tier, note) in SEEDED.items():
        ddb.put_item(TableName=table, Item={"pk": {"S": pk}, "tier": {"S": tier},
                                            "note": {"S": note}})

    iam.create_role(
        RoleName=role, Tags=label,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="scan-table-and-index",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:Scan"],
            "Resource": [table_arn, f"{table_arn}/index/{GSI}"]}]}))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    api = appsync.create_graphql_api(name=table, authenticationType="AWS_IAM",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    status = _wait_for(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                       lambda s: s in ("SUCCESS", "FAILED"), "the schema to be created", 120.0)
    assert status == "SUCCESS", f"schema creation ended {status!r}, expected 'SUCCESS'"
    appsync.create_data_source(
        apiId=api_id, name="rows", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, template in REQUESTS.items():
        appsync.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                                dataSourceName="rows",
                                requestMappingTemplate=json.dumps(template),
                                responseMappingTemplate=RESPONSE)
    url = api["uris"]["GRAPHQL"]

    # The role reaches AppSync only once IAM propagates, so the plain scan is read until it lands.
    want_whole = SEEDED
    _wait_for(ctx, lambda: _post(ctx, url, "whole"),
              lambda b: _rows(b, "whole") == want_whole,
              "the plain table Scan to return both items with every attribute", 180.0)

    # The index fills asynchronously; a keys-only index carries pk and tier, never note.
    want_index = {pk: (tier, None) for pk, (tier, _) in SEEDED.items()}
    _wait_for(ctx, lambda: _post(ctx, url, "indexProjected"),
              lambda b: _rows(b, "indexProjected") == want_index,
              "the indexed ALL_PROJECTED_ATTRIBUTES Scan to return the projected items", 180.0)

    body = _wait_for(ctx, lambda: _post(ctx, url, "tableProjected"), _iam_settled,
                     "the table-level projected resolver to be past IAM propagation", 120.0)
    errors = body.get("errors") or []
    assert len(errors) == 1, f"the table-level projected Scan must carry one error: {body!r}"
    message = re.sub(r"Request ID: [A-Za-z0-9-]+", "Request ID: <id>",
                     errors[0].get("message") or "")
    # The SDK attempt count varies with retries, so only its presence is graded.
    message = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", message)
    got = (errors[0].get("errorType"), message)
    expected = (
        "DynamoDB:DynamoDbException",
        "1 validation error detected: ALL_PROJECTED_ATTRIBUTES can be used only when Querying "
        "using an IndexName (Service: DynamoDb, Status Code: 400, Request ID: <id>) "
        "(SDK Attempt Count: <n>)",
    )
    assert got == expected, f"the table-level projected Scan gave {got!r}, expected {expected!r}"
    assert (body.get("data") or {}).get("tableProjected") is None, (
        f"the refused Scan still resolved a page: {body.get('data')!r}")

    body = _wait_for(ctx, lambda: _post(ctx, url, "indexProjected"), _iam_settled,
                     "the indexed resolver to answer again", 120.0)
    assert _rows(body, "indexProjected") == want_index, (
        f"after the refusal the indexed Scan answered {body!r}, expected rows {want_index!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

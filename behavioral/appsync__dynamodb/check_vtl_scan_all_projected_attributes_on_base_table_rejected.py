"""vtl-scan-all-projected-attributes-on-base-table-rejected."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-scan-all-projected-attributes-on-base-table-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

GENRE_INDEX = "byGenre"

SCHEMA = """type Track { id: ID! genre: String title: String notes: String }
type Listing { items: [Track] }
type Query { listing(useIndex: Boolean!, select: String!): Listing }
schema { query: Query }
"""

# The index is named only when the caller asks for it; the select value is the caller's.
REQUEST_TEMPLATE = """{
  "version": "2017-02-28",
  "operation": "Scan",
  #if($ctx.args.useIndex)
  "index": "byGenre",
  #end
  "select": $util.toJson($ctx.args.select)
}"""

RESPONSE_TEMPLATE = """#if($ctx.error)
$util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson({"items": $ctx.result.items})"""

DOCUMENT = ("query Listing($i: Boolean!, $s: String!) "
            "{ listing(useIndex: $i, select: $s) { items { id genre title notes } } }")

TRACKS = {
    "trk-1": {"genre": "jazz", "title": "Night Ferry", "notes": "first take"},
    "trk-2": {"genre": "folk", "title": "Low Meadow", "notes": "mono mix"},
}


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_role(iam, role: str) -> None:
    """Remove the inline policy, then the role itself."""
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="scan-table"),
              "NoSuchEntity")()
    iam.delete_role(RoleName=role)


def _ask(ctx, url: str, use_index: bool, select: str) -> tuple[int, dict]:
    """Send the listing query signed for AppSync; the HTTP status and the decoded body."""
    payload = json.dumps({"query": DOCUMENT, "variables": {"i": use_index, "s": select}})
    frozen = ctx.client("appsync")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="POST", url=url, data=payload,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(frozen, "appsync", ctx.region).add_auth(req)
    resp = requests.post(url, data=payload, headers=dict(req.headers),
                         verify=ctx.http_verify, timeout=30)
    return resp.status_code, resp.json()


def _rows(body: dict) -> dict:
    """The listed tracks keyed by id, or {} when the field carries none."""
    listing = (body.get("data") or {}).get("listing") or {}
    return {t["id"]: t for t in listing.get("items") or []}


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL Scan resolver selecting ALL_PROJECTED_ATTRIBUTES on the base table is refused by
    DynamoDB, while the same select through an index returns only projected attributes.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-scan.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-tracks-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "genre", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": GENRE_INDEX,
            "KeySchema": [{"AttributeName": "genre", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "INCLUDE", "NonKeyAttributes": ["title"]},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    for track_id, attrs in TRACKS.items():
        ddb.put_item(TableName=table, Item={
            "id": {"S": track_id}, **{k: {"S": v} for k, v in attrs.items()}})

    role = ctx.unique_name("sim2real-xsvc-scanrole-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="scan-table", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:Scan",
            "Resource": [table_arn, f"{table_arn}/index/{GENRE_INDEX}"]}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-tracks-"),
                                     authenticationType="AWS_IAM",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    deadline = time.monotonic() + 120
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)["status"]
        if state != "PROCESSING":
            break
        assert time.monotonic() < deadline, f"schema creation still {state!r} at the deadline"
        time.sleep(2)
    assert state == "SUCCESS", f"schema creation ended {state!r}"
    appsync.create_data_source(
        apiId=api_id, name="tracks", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="listing", dataSourceName="tracks",
        requestMappingTemplate=REQUEST_TEMPLATE, responseMappingTemplate=RESPONSE_TEMPLATE)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # The service role reaches AppSync only once IAM propagates, and the index fills
    # asynchronously, so the indexed scan is retried with backoff until it lists both tracks.
    want = {tid: {"id": tid, "genre": a["genre"], "title": a["title"], "notes": None}
            for tid, a in TRACKS.items()}
    pause = 1.0
    for attempt in range(10):
        status_code, body = _ask(ctx, url, True, "ALL_PROJECTED_ATTRIBUTES")
        if status_code == 200 and not body.get("errors") and _rows(body) == want:
            break
        assert attempt < 9, f"the indexed scan never listed {want!r}: {status_code} {body!r}"
        time.sleep(pause)
        pause = min(pause * 2, 16.0)

    status_code, body = _ask(ctx, url, False, "ALL_PROJECTED_ATTRIBUTES")
    assert status_code == 200, f"the base-table scan answered HTTP {status_code}: {body!r}"
    errors = body.get("errors") or []
    assert len(errors) == 1, f"the base-table scan carried {len(errors)} errors: {body!r}"
    # AppSync appends its SDK framing (service, status, request id, attempt count) to the
    # DynamoDB message; only the refusal DynamoDB itself returned is compared.
    message = re.sub(r"(?: \(Service: [^)]*\))?(?: \(SDK Attempt Count: \d+\))?$", "",
                     errors[0].get("message") or "", count=1)
    got = (errors[0].get("errorType"), message)
    expected = (
        "DynamoDB:DynamoDbException",
        "1 validation error detected: ALL_PROJECTED_ATTRIBUTES can be used only when Querying "
        "using an IndexName",
    )
    assert got == expected, f"the base-table scan was refused with {got!r}, expected {expected!r}"
    assert (body.get("data") or {}).get("listing") is None, (
        f"the refused scan still listed tracks: {body.get('data')!r}")

    # The legal neighbour on the same table: ALL_ATTRIBUTES returns every stored attribute.
    full = {tid: {"id": tid, **a} for tid, a in TRACKS.items()}
    status_code, body = _ask(ctx, url, False, "ALL_ATTRIBUTES")
    assert status_code == 200 and not body.get("errors"), (
        f"the ALL_ATTRIBUTES base-table scan answered {status_code}: {body!r}")
    assert _rows(body) == full, f"the ALL_ATTRIBUTES scan listed {_rows(body)!r}, expected {full!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

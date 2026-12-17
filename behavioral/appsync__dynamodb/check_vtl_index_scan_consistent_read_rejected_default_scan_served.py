"""vtl-index-scan-consistent-read-rejected-default-scan-served."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-index-scan-consistent-read-rejected-default-scan-served"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

INDEX = "by-harbour"

TYPES = """
type Vessel { hull: ID! harbour: String tonnage: Int }
type Query {
  indexOmitted: [Vessel]
  indexFalse: [Vessel]
  indexTrue: [Vessel]
  tableTrue: [Vessel]
}
schema { query: Query }
"""

# Each field scans with one consistentRead setting; "omit" leaves the member out entirely.
_SCAN_VTL = {
    "indexOmitted": ('{"version": "2018-05-29", "operation": "Scan", "index": "%s"}' % INDEX),
    "indexFalse": ('{"version": "2018-05-29", "operation": "Scan", "index": "%s", '
                   '"consistentRead": false}' % INDEX),
    "indexTrue": ('{"version": "2018-05-29", "operation": "Scan", "index": "%s", '
                  '"consistentRead": true}' % INDEX),
    "tableTrue": '{"version": "2018-05-29", "operation": "Scan", "consistentRead": true}',
}

RESPONSE_VTL = """#if($ctx.error)
$util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result.items)"""

FLEET = [
    {"hull": "hl-101", "harbour": "kestrel-bay", "tonnage": 480},
    {"hull": "hl-102", "harbour": "kestrel-bay", "tonnage": 1210},
    {"hull": "hl-103", "harbour": "osprey-reach", "tonnage": 75},
]


def _teardown(undo, *gone):
    """A cleanup that runs ``undo``; it swallows only the codes meaning the resource is gone."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _deadline(ctx, want_s):
    """A monotonic deadline ``want_s`` away, kept inside what the check has left."""
    left = ctx.time_left()
    if left is not None:
        want_s = max(10.0, min(want_s, left - 40.0))
    return time.monotonic() + want_s


def _post(ctx, url, key, field):
    """Ask for one field with the API key; the decoded GraphQL body."""
    resp = requests.post(
        url, json={"query": "query { %s { hull harbour tonnage } }" % field},
        headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"{field} answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _by_hull(body, field):
    rows = (body.get("data") or {}).get(field)
    assert isinstance(rows, list), f"{field} returned no item list: {body!r}"
    return sorted(rows, key=lambda r: r["hull"])


def _first_post(ctx, url, key, field):
    """The first request through the new data source role, repeated while AppSync cannot use it."""
    until = _deadline(ctx, 120.0)
    pause = 1.0
    for _ in range(10):
        body = _post(ctx, url, key, field)
        text = " ".join(e.get("message") or "" for e in body.get("errors") or [])
        if not any(w in text for w in ("assume", "not authorized", "security token")):
            return body
        assert time.monotonic() < until, f"the data source role never became usable: {body!r}"
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"the data source role never became usable: {body!r}")


def _index_full(ctx, url, key):
    """Poll the defaulted index Scan until the index holds the whole fleet; a GSI fills later."""
    until = _deadline(ctx, 90.0)
    while True:
        body = _post(ctx, url, key, "indexOmitted")
        if not body.get("errors") and _by_hull(body, "indexOmitted") == FLEET:
            return body
        assert time.monotonic() < until, f"the index Scan never returned the fleet: {body!r}"
        time.sleep(1.5)


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL Scan on a global secondary index that omits consistentRead reads eventually and is
    served like consistentRead false; the same Scan asking for a consistent read is refused.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-scan.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/GSI.html
    """
    appsync, ddb, iam = ctx.client("appsync"), ctx.client("dynamodb"), ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-vessel-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "hull", "AttributeType": "S"},
                              {"AttributeName": "harbour", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "hull", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": INDEX,
            "KeySchema": [{"AttributeName": "harbour", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "ALL"},
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    for v in FLEET:
        ddb.put_item(TableName=table, Item={
            "hull": {"S": v["hull"]}, "harbour": {"S": v["harbour"]},
            "tonnage": {"N": str(v["tonnage"])}})

    role = ctx.unique_name("sim2real-xsvc-vesselrole-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="scan-fleet", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:Scan",
            "Resource": [table_arn, f"{table_arn}/index/{INDEX}"]}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="scan-fleet"), "NoSuchEntity"))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-vesselapi-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})
    api_id = api["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=TYPES.encode())
    until = _deadline(ctx, 120.0)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)["status"]
        if state in ("SUCCESS", "FAILED"):
            break
        assert time.monotonic() < until, f"schema creation was still {state!r} at the deadline"
        time.sleep(2)
    assert state == "SUCCESS", f"schema creation ended {state!r}"
    appsync.create_data_source(apiId=api_id, name="fleet", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    for field, request_vtl in _SCAN_VTL.items():
        appsync.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                                dataSourceName="fleet", requestMappingTemplate=request_vtl,
                                responseMappingTemplate=RESPONSE_VTL)
    url = ctx.endpoint_url(api["graphqlApi"]["uris"]["GRAPHQL"])

    # Control: a consistent Scan of the base table is legal and sees every item at once.
    body = _first_post(ctx, url, key, "tableTrue")
    assert not body.get("errors"), f"the consistent base-table Scan was refused: {body!r}"
    assert _by_hull(body, "tableTrue") == FLEET, f"the base-table Scan returned {body!r}"

    # Omitting consistentRead on the index is served: the default is an eventual read.
    _index_full(ctx, url, key)
    body = _post(ctx, url, key, "indexFalse")
    assert not body.get("errors") and _by_hull(body, "indexFalse") == FLEET, (
        f"the index Scan with consistentRead false answered {body!r}")

    body = _post(ctx, url, key, "indexTrue")
    errors = body.get("errors") or []
    assert len(errors) == 1, f"the consistent index Scan carried {len(errors)} errors: {body!r}"
    # DynamoDB's own message, without the client wrapper AppSync appends (service, request id).
    message = (errors[0].get("message") or "").split(" (Service: ", 1)[0]
    got = (errors[0].get("errorType"), message, errors[0].get("path"))
    want = ("DynamoDB:DynamoDbException",
            "Consistent reads are not supported on global secondary indexes",
            ["indexTrue"])
    assert got == want, f"the consistent index Scan was refused as {got!r}, expected {want!r}"
    assert (body.get("data") or {}).get("indexTrue") is None, (
        f"the refused index Scan still returned items: {body.get('data')!r}")

    # The refusal is per request: the defaulted index Scan still serves the fleet afterwards.
    body = _post(ctx, url, key, "indexOmitted")
    assert not body.get("errors") and _by_hull(body, "indexOmitted") == FLEET, (
        f"after the refusal the defaulted index Scan answered {body!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

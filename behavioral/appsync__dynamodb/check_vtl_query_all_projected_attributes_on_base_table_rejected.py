"""vtl-query-all-projected-attributes-on-base-table-rejected."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-query-all-projected-attributes-on-base-table-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

AUTHOR_INDEX = "byAuthor"

SCHEMA = """type Volume { shelf: String! slot: String! author: String title: String }
type Shelf { volumes: [Volume] }
type Query { shelf(name: String!, useIndex: Boolean!, select: String!): Shelf }
schema { query: Query }
"""

# Both forms key on the partition attribute alone; only the index name differs.
REQUEST_TEMPLATE = """{
  "version": "2018-05-29",
  "operation": "Query",
  #if($ctx.args.useIndex)
  "index": "byAuthor",
  #end
  "query": {
    "expression": "shelf = :s",
    "expressionValues": { ":s": $util.dynamodb.toDynamoDBJson($ctx.args.name) }
  },
  "select": $util.toJson($ctx.args.select)
}"""

RESPONSE_TEMPLATE = """#if($ctx.error)
$util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson({"volumes": $ctx.result.items})"""

DOCUMENT = ("query Shelf($n: String!, $i: Boolean!, $s: String!) "
            "{ shelf(name: $n, useIndex: $i, select: $s) { volumes { shelf slot author title } } }")

SHELF = "east-wing"
VOLUMES = {
    "a01": {"author": "Okafor", "title": "Tidal Ledger"},
    "a02": {"author": "Brandt", "title": "Glass Orchard"},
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
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="query-table"),
              "NoSuchEntity")()
    iam.delete_role(RoleName=role)


def _ask(ctx, url: str, use_index: bool, select: str) -> tuple[int, dict]:
    """Send the shelf query signed for AppSync; the HTTP status and the decoded body."""
    payload = json.dumps({"query": DOCUMENT,
                          "variables": {"n": SHELF, "i": use_index, "s": select}})
    frozen = ctx.client("appsync")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="POST", url=url, data=payload,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(frozen, "appsync", ctx.region).add_auth(req)
    resp = requests.post(url, data=payload, headers=dict(req.headers),
                         verify=ctx.http_verify, timeout=30)
    return resp.status_code, resp.json()


def _volumes(body: dict) -> dict:
    """The returned volumes keyed by slot, or {} when the field carries none."""
    shelf = (body.get("data") or {}).get("shelf") or {}
    return {v["slot"]: v for v in shelf.get("volumes") or []}


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL Query resolver selecting ALL_PROJECTED_ATTRIBUTES without an index is refused, while
    the same query through a keys-only local index returns keys alone and ALL_ATTRIBUTES returns all.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-query.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-volumes-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "shelf", "AttributeType": "S"},
                              {"AttributeName": "slot", "AttributeType": "S"},
                              {"AttributeName": "author", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "shelf", "KeyType": "HASH"},
                   {"AttributeName": "slot", "KeyType": "RANGE"}],
        LocalSecondaryIndexes=[{
            "IndexName": AUTHOR_INDEX,
            "KeySchema": [{"AttributeName": "shelf", "KeyType": "HASH"},
                          {"AttributeName": "author", "KeyType": "RANGE"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    for slot, attrs in VOLUMES.items():
        ddb.put_item(TableName=table, Item={
            "shelf": {"S": SHELF}, "slot": {"S": slot},
            **{k: {"S": v} for k, v in attrs.items()}})

    role = ctx.unique_name("sim2real-xsvc-queryrole-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="query-table", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:Query",
            "Resource": [table_arn, f"{table_arn}/index/{AUTHOR_INDEX}"]}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-volumes-"),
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
        apiId=api_id, name="volumes", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="shelf", dataSourceName="volumes",
        requestMappingTemplate=REQUEST_TEMPLATE, responseMappingTemplate=RESPONSE_TEMPLATE)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # The service role reaches AppSync only once IAM propagates, so the indexed query is
    # retried with backoff until it answers.
    keys_only = {slot: {"shelf": SHELF, "slot": slot, "author": a["author"], "title": None}
                 for slot, a in VOLUMES.items()}
    pause = 1.0
    for attempt in range(10):
        status_code, body = _ask(ctx, url, True, "ALL_PROJECTED_ATTRIBUTES")
        if status_code == 200 and not body.get("errors"):
            break
        assert attempt < 9, f"the indexed query never answered: {status_code} {body!r}"
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    assert _volumes(body) == keys_only, (
        f"the keys-only index returned {_volumes(body)!r}, expected {keys_only!r}")

    status_code, body = _ask(ctx, url, False, "ALL_PROJECTED_ATTRIBUTES")
    assert status_code == 200, f"the base-table query answered HTTP {status_code}: {body!r}"
    errors = body.get("errors") or []
    assert len(errors) == 1, f"the base-table query carried {len(errors)} errors: {body!r}"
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
    assert got == expected, f"the base-table query was refused with {got!r}, expected {expected!r}"
    assert (body.get("data") or {}).get("shelf") is None, (
        f"the refused query still returned volumes: {body.get('data')!r}")

    # The legal neighbour on the same key condition: ALL_ATTRIBUTES returns the titles too.
    full = {slot: {"shelf": SHELF, "slot": slot, **a} for slot, a in VOLUMES.items()}
    status_code, body = _ask(ctx, url, False, "ALL_ATTRIBUTES")
    assert status_code == 200 and not body.get("errors"), (
        f"the ALL_ATTRIBUTES base-table query answered {status_code}: {body!r}")
    assert _volumes(body) == full, (
        f"the ALL_ATTRIBUTES query returned {_volumes(body)!r}, expected {full!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""vtl-query-all-attributes-on-keys-only-gsi-rejected."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-query-all-attributes-on-keys-only-gsi-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

COURSE_INDEX = "byCourse"

SCHEMA = """type Lap { rider: ID! course: String time: Int }
type Board { laps: [Lap] }
type Query { board(course: String!, select: String!): Board }
schema { query: Query }
"""

# The query always reads the keys-only global index; the select value is the caller's.
REQUEST_TEMPLATE = """{
  "version": "2018-05-29",
  "operation": "Query",
  "index": "byCourse",
  "query": {
    "expression": "#c = :c",
    "expressionNames": { "#c": "course" },
    "expressionValues": { ":c": $util.dynamodb.toDynamoDBJson($ctx.args.course) }
  },
  "select": $util.toJson($ctx.args.select)
}"""

RESPONSE_TEMPLATE = """#if($ctx.error)
$util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson({"laps": $ctx.result.items})"""

DOCUMENT = ("query Board($c: String!, $s: String!) "
            "{ board(course: $c, select: $s) { laps { rider course time } } }")

COURSE = "hill-loop"
LAPS = {"rider-a": 312, "rider-b": 298}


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
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="query-laps"),
              "NoSuchEntity")()
    iam.delete_role(RoleName=role)


def _ask(ctx, url: str, select: str) -> tuple[int, dict]:
    """Send the board query signed for AppSync; the HTTP status and the decoded body."""
    payload = json.dumps({"query": DOCUMENT, "variables": {"c": COURSE, "s": select}})
    frozen = ctx.client("appsync")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="POST", url=url, data=payload,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(frozen, "appsync", ctx.region).add_auth(req)
    resp = requests.post(url, data=payload, headers=dict(req.headers),
                         verify=ctx.http_verify, timeout=30)
    return resp.status_code, resp.json()


def _laps(body: dict) -> dict:
    """The returned laps keyed by rider, or {} when the field carries none."""
    board = (body.get("data") or {}).get("board") or {}
    return {lap["rider"]: lap for lap in board.get("laps") or []}


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL Query resolver selecting ALL_ATTRIBUTES on a keys-only global index is refused, since a
    global index cannot fetch from its table; ALL_PROJECTED_ATTRIBUTES returns the keys alone.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-query.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-laps-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "rider", "AttributeType": "S"},
                              {"AttributeName": "course", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "rider", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": COURSE_INDEX,
            "KeySchema": [{"AttributeName": "course", "KeyType": "HASH"}],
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
    for rider, seconds in LAPS.items():
        ddb.put_item(TableName=table, Item={
            "rider": {"S": rider}, "course": {"S": COURSE}, "time": {"N": str(seconds)}})

    role = ctx.unique_name("sim2real-xsvc-laprole-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="query-laps", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:Query",
            "Resource": f"{table_arn}/index/{COURSE_INDEX}"}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-laps-"),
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
        apiId=api_id, name="laps", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="board", dataSourceName="laps",
        requestMappingTemplate=REQUEST_TEMPLATE, responseMappingTemplate=RESPONSE_TEMPLATE)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # The service role reaches AppSync only once IAM propagates, and the global index fills
    # asynchronously, so the legal select is retried with backoff until it lists both riders.
    keys_only = {rider: {"rider": rider, "course": COURSE, "time": None} for rider in LAPS}
    pause = 1.0
    for attempt in range(10):
        status_code, body = _ask(ctx, url, "ALL_PROJECTED_ATTRIBUTES")
        if status_code == 200 and not body.get("errors") and _laps(body) == keys_only:
            break
        assert attempt < 9, f"the index query never listed {keys_only!r}: {status_code} {body!r}"
        time.sleep(pause)
        pause = min(pause * 2, 16.0)

    status_code, body = _ask(ctx, url, "ALL_ATTRIBUTES")
    assert status_code == 200, f"the ALL_ATTRIBUTES query answered HTTP {status_code}: {body!r}"
    errors = body.get("errors") or []
    assert len(errors) == 1, f"the ALL_ATTRIBUTES query carried {len(errors)} errors: {body!r}"
    # AppSync appends its SDK framing (service, status, request id, attempt count) to the
    # DynamoDB message; only the refusal DynamoDB itself returned is compared.
    message = re.sub(r"(?: \(Service: [^)]*\))?(?: \(SDK Attempt Count: \d+\))?$", "",
                     errors[0].get("message") or "", count=1)
    got = (errors[0].get("errorType"), message)
    expected = (
        "DynamoDB:DynamoDbException",
        "One or more parameter values were invalid: Select type ALL_ATTRIBUTES is not supported "
        f"for global secondary index {COURSE_INDEX} because its projection type is not ALL",
    )
    assert got == expected, f"the ALL_ATTRIBUTES query was refused with {got!r}, expected {expected!r}"
    assert (body.get("data") or {}).get("board") is None, (
        f"the refused query still returned laps: {body.get('data')!r}")

    # The table still holds every lap time the index does not project.
    stored = ddb.scan(TableName=table, ConsistentRead=True)["Items"]
    seen = {i["rider"]["S"]: int(i["time"]["N"]) for i in stored}
    assert seen == LAPS, f"the table now holds {seen!r}, expected {LAPS!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

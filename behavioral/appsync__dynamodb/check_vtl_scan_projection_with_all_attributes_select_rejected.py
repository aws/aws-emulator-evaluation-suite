"""vtl-scan-projection-with-all-attributes-select-rejected."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-scan-projection-with-all-attributes-select-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SCHEMA = """type Gauge { code: ID! site: String reading: Int }
type Sweep { gauges: [Gauge] }
type Query { sweep(select: String!): Sweep }
schema { query: Query }
"""

# The projection is fixed; only the select value the caller passes varies.
REQUEST_TEMPLATE = """{
  "version": "2018-05-29",
  "operation": "Scan",
  "consistentRead": true,
  "projection": {
    "expression": "#c, #s",
    "expressionNames": { "#c": "code", "#s": "site" }
  },
  "select": $util.toJson($ctx.args.select)
}"""

RESPONSE_TEMPLATE = """#if($ctx.error)
$util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson({"gauges": $ctx.result.items})"""

DOCUMENT = "query Sweep($s: String!) { sweep(select: $s) { gauges { code site reading } } }"

GAUGES = {"g-north": ("ridge", 41), "g-south": ("delta", 7)}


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
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="scan-gauges"),
              "NoSuchEntity")()
    iam.delete_role(RoleName=role)


def _ask(ctx, url: str, select: str) -> tuple[int, dict]:
    """Send the sweep query signed for AppSync; the HTTP status and the decoded body."""
    payload = json.dumps({"query": DOCUMENT, "variables": {"s": select}})
    frozen = ctx.client("appsync")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="POST", url=url, data=payload,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(frozen, "appsync", ctx.region).add_auth(req)
    resp = requests.post(url, data=payload, headers=dict(req.headers),
                         verify=ctx.http_verify, timeout=30)
    return resp.status_code, resp.json()


def _gauges(body: dict) -> dict:
    """The returned gauges keyed by code, or {} when the field carries none."""
    sweep = (body.get("data") or {}).get("sweep") or {}
    return {g["code"]: g for g in sweep.get("gauges") or []}


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A VTL Scan resolver pairing a projection with select ALL_ATTRIBUTES is refused, while the
    same projection with SPECIFIC_ATTRIBUTES returns exactly the projected attributes.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/aws-appsync-resolver-mapping-template-reference-dynamodb-projections.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-gauges-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "code", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "code", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    for code, (site, reading) in GAUGES.items():
        ddb.put_item(TableName=table, Item={
            "code": {"S": code}, "site": {"S": site}, "reading": {"N": str(reading)}})

    role = ctx.unique_name("sim2real-xsvc-gaugerole-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="scan-gauges", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:Scan", "Resource": table_arn}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-gauges-"),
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
        apiId=api_id, name="gauges", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="sweep", dataSourceName="gauges",
        requestMappingTemplate=REQUEST_TEMPLATE, responseMappingTemplate=RESPONSE_TEMPLATE)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # The service role reaches AppSync only once IAM propagates, so the legal select is
    # retried with backoff until it answers.
    projected = {code: {"code": code, "site": site, "reading": None}
                 for code, (site, _) in GAUGES.items()}
    pause = 1.0
    for attempt in range(10):
        status_code, body = _ask(ctx, url, "SPECIFIC_ATTRIBUTES")
        if status_code == 200 and not body.get("errors"):
            break
        assert attempt < 9, f"the SPECIFIC_ATTRIBUTES scan never answered: {status_code} {body!r}"
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    assert _gauges(body) == projected, (
        f"the projected scan returned {_gauges(body)!r}, expected {projected!r}")

    status_code, body = _ask(ctx, url, "ALL_ATTRIBUTES")
    assert status_code == 200, f"the ALL_ATTRIBUTES scan answered HTTP {status_code}: {body!r}"
    errors = body.get("errors") or []
    assert len(errors) == 1, f"the ALL_ATTRIBUTES scan carried {len(errors)} errors: {body!r}"
    # AppSync appends its SDK framing (service, status, request id, attempt count) to the
    # DynamoDB message; only the refusal DynamoDB itself returned is compared.
    message = re.sub(r"(?: \(Service: [^)]*\))?(?: \(SDK Attempt Count: \d+\))?$", "",
                     errors[0].get("message") or "", count=1)
    got = (errors[0].get("errorType"), message)
    expected = (
        "DynamoDB:DynamoDbException",
        "1 validation error detected: Cannot specify the ProjectionExpression when choosing to "
        "get ALL_ATTRIBUTES",
    )
    assert got == expected, f"the ALL_ATTRIBUTES scan was refused with {got!r}, expected {expected!r}"
    assert (body.get("data") or {}).get("sweep") is None, (
        f"the refused scan still returned gauges: {body.get('data')!r}")

    # Nothing about the table changed: an independent read still finds every stored attribute.
    stored = ddb.scan(TableName=table, ConsistentRead=True)["Items"]
    seen = {i["code"]["S"]: (i["site"]["S"], int(i["reading"]["N"])) for i in stored}
    assert seen == GAUGES, f"the table now holds {seen!r}, expected {GAUGES!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

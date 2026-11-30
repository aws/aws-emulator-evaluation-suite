"""parallel-scan-resolver-segment-without-total-segments-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-scan-resolver-segment-without-total-segments-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Seat { label: ID! level: Int }
type SeatBatch { items: [Seat] }
type Query { slice(of: Int): SeatBatch }
schema { query: Query }
"""

# segment is always 0; totalSegments is added only when the caller passes `of`.
FIRST_SLICE = """export function request(ctx) {
  const out = { operation: 'Scan', segment: 0, consistentRead: true };
  if (ctx.args.of !== undefined && ctx.args.of !== null) {
    out.totalSegments = ctx.args.of;
  }
  return out;
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

SEATS = {"a1": 1, "a2": 1, "b1": 2, "b2": 2, "c1": 3}
JS = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}


def _teardown(undo, *not_found):
    """A cleanup for ``undo`` that tolerates only the given not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, done, what, cap_s=180.0):
    """Read until ``done``; the wait never outlasts the check's remaining time, with a floor."""
    left = ctx.time_left()
    budget = max(15.0, min(cap_s, (left if left is not None else cap_s) - 45.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"waited {budget:.0f}s for {what}; last read {value!r}")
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


def _query(ctx, url, api_key, text):
    """Send ``text`` as one API-key-authorised GraphQL request; returns the parsed reply."""
    payload = json.dumps({"query": text}).encode()
    req = urllib.request.Request(url, data=payload, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "x-api-key": api_key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        return {"httpStatus": exc.code, "raw": exc.read().decode("utf-8", "replace")}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Scan resolver naming segment 0 with no totalSegments is refused and returns nothing, while
    segment 0 of a one-segment scan returns every item stored in the DynamoDB table.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-scan.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-segonly-")
    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     KeySchema=[{"AttributeName": "label", "KeyType": "HASH"}],
                     AttributeDefinitions=[{"AttributeName": "label", "AttributeType": "S"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    arn = _wait(ctx, lambda: ddb.describe_table(TableName=table)["Table"],
                lambda t: t["TableStatus"] == "ACTIVE", "the table to be ACTIVE")["TableArn"]
    for label, level in SEATS.items():
        ddb.put_item(TableName=table, Item={"label": {"S": label}, "level": {"N": str(level)}})

    role = ctx.unique_name("sim2real-xsvc-segonly-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(doc),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def delete_role():
        try:
            iam.delete_role_policy(RoleName=role, PolicyName="seat-scan")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_teardown(delete_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="seat-scan", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["dynamodb:Scan"], "Resource": arn}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-segonly-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    done = _wait(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                 lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert done["status"] == "SUCCESS", f"schema creation ended as {done!r}"
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.create_data_source(apiId=api_id, name="seats", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="slice",
                            dataSourceName="seats", runtime=JS, code=FIRST_SLICE)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # Repeated only until the data source can assume its freshly created role.
    whole = _wait(ctx, lambda: _query(ctx, url, api_key, "{ slice(of: 1) { items { label level } } }"),
                  lambda r: (r.get("data") or {}).get("slice") is not None,
                  "the one-segment scan to answer")
    assert "errors" not in whole, f"the one-segment scan also reported {whole['errors']!r}"
    got = {i["label"]: i["level"] for i in whole["data"]["slice"]["items"]}
    assert got == SEATS, f"segment 0 of 1 returned {got!r}, expected every seat {SEATS!r}"

    refused = _query(ctx, url, api_key, "{ slice { items { label level } } }")
    assert refused.get("data") == {"slice": None}, (
        f"segment without totalSegments still returned data: {refused!r}"
    )
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected one error for the missing totalSegments, got {refused!r}"
    seen = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    assert seen == ("Code", "If Segment is provided, TotalSegments must be provided", ["slice"]), (
        f"segment without totalSegments was refused as {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

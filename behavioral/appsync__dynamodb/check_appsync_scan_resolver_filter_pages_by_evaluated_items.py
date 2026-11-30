"""appsync-scan-resolver-filter-pages-by-evaluated-items."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-scan-resolver-filter-pages-by-evaluated-items"
GROUP = "scan"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query {
  tickets(state: String!, limit: Int!, nextToken: String): AWSJSON
}
schema { query: Query }
"""

RESOLVER = """import * as ddb from '@aws-appsync/utils/dynamodb';
export function request(ctx) {
  return ddb.scan({
    filter: { state: { eq: ctx.args.state } },
    limit: ctx.args.limit,
    nextToken: ctx.args.nextToken,
    consistentRead: true,
  });
}
export function response(ctx) {
  const failure = ctx.error ? { type: ctx.error.type, message: ctx.error.message } : null;
  return { outcome: ctx.result === undefined ? null : ctx.result, failure };
}
"""

DOCUMENT = "query Q($s: String!, $l: Int!, $n: String) { tickets(state: $s, limit: $l, nextToken: $n) }"

#: Seven tickets: four open, three closed. A page may evaluate at most PAGE items.
TICKETS = {"t-01": "open", "t-02": "closed", "t-03": "open", "t-04": "open",
           "t-05": "closed", "t-06": "open", "t-07": "closed"}
PAGE = 2


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _graphql(ctx, url: str, document: str, variables: dict) -> dict:
    """POST a SigV4-signed GraphQL document to the API's published endpoint; return the body."""
    target, extra = ctx.endpoint_route(url)
    body = json.dumps({"query": document, "variables": variables})
    creds = ctx.client("appsync")._request_signer._credentials.get_frozen_credentials()
    signed = AWSRequest(method="POST", url=target, data=body,
                        headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(signed)
    resp = requests.post(target, data=body, headers={**dict(signed.headers), **extra},
                         verify=ctx.http_verify, timeout=30)
    assert resp.status_code == 200, f"GraphQL POST answered HTTP {resp.status_code}: {resp.text[:400]!r}"
    return resp.json()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A scan resolver's limit bounds the items each page evaluates, its filter drops the rest
    after evaluation, and following nextToken visits every item once and returns each match once.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-scan.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    asy = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-scan-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-scan-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "appsync.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def remove_role() -> None:
        try:
            iam.delete_role_policy(RoleName=role, PolicyName="scan-table")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_teardown(remove_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="scan-table", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:Scan"],
            "Resource": f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{table}",
        }],
    }))

    api = asy.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-scan-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: asy.delete_graphql_api(apiId=api_id), "NotFoundException"))
    asy.start_schema_creation(apiId=api_id, definition=SDL.encode())
    deadline = time.monotonic() + min(120.0, ctx.time_left() or 120.0)
    while True:
        status = asy.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"
    asy.create_data_source(
        apiId=api_id, name="desk", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    asy.create_resolver(
        apiId=api_id, typeName="Query", fieldName="tickets", kind="UNIT", dataSourceName="desk",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=RESOLVER,
    )

    for ticket, state in TICKETS.items():
        ddb.put_item(TableName=table, Item={"id": {"S": ticket}, "state": {"S": state}})
    url = api["uris"]["GRAPHQL"]

    def page(token):
        reply = _graphql(ctx, url, DOCUMENT, {"s": "open", "l": PAGE, "n": token})
        assert "errors" not in reply, f"the GraphQL response carried errors: {reply['errors']!r}"
        return json.loads(reply["data"]["tickets"])

    # The first page retries while AppSync cannot yet assume the new role.
    for attempt in range(8):
        first = page(None)
        if first["failure"] is None:
            break
        time.sleep(min(2 ** attempt, 10))
    assert first["failure"] is None, f"the scan resolver kept failing: {first['failure']!r}"

    pages = [first["outcome"]]
    while pages[-1]["nextToken"] and len(pages) <= len(TICKETS):
        nxt = page(pages[-1]["nextToken"])
        assert nxt["failure"] is None, f"page {len(pages) + 1} failed: {nxt['failure']!r}"
        pages.append(nxt["outcome"])
    assert pages[-1]["nextToken"] is None, f"the scan still had a nextToken after {len(pages)} pages"

    for number, got in enumerate(pages, 1):
        assert got["scannedCount"] <= PAGE, (
            f"page {number} evaluated {got['scannedCount']} items with a limit of {PAGE}"
        )
        assert len(got["items"]) <= got["scannedCount"], (
            f"page {number} returned {len(got['items'])} items but evaluated {got['scannedCount']}"
        )
    evaluated = sum(got["scannedCount"] for got in pages)
    assert evaluated == len(TICKETS), f"the pages evaluated {evaluated} items in all, expected 7"

    matched = [item["id"] for got in pages for item in got["items"]]
    assert sorted(matched) == sorted(t for t, s in TICKETS.items() if s == "open"), (
        f"the pages returned tickets {sorted(matched)!r}; expected each open ticket exactly once"
    )
    assert all(item["state"] == "open" for got in pages for item in got["items"]), (
        f"a page returned a ticket that is not open: {[got['items'] for got in pages]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

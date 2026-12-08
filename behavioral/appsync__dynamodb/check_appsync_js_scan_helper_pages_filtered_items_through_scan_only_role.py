"""appsync-js-scan-helper-pages-filtered-items-through-scan-only-role."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-scan-helper-pages-filtered-items-through-scan-only-role"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """schema { query: Query }
type Crate { pk: String! colour: String weight: Int }
type CratePage { items: [Crate] nextToken: String }
type Query { cratesOf(colour: String!, nextToken: String): CratePage }
"""

# The request is built only by the module's scan(); two items are evaluated per page.
SCAN_CODE = """import { util } from '@aws-appsync/utils';
import * as ddb from '@aws-appsync/utils/dynamodb';

export function request(ctx) {
  return ddb.scan({
    filter: { colour: { eq: ctx.args.colour } },
    limit: 2,
    consistentRead: true,
    nextToken: ctx.args.nextToken,
  });
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return { items: ctx.result.items, nextToken: ctx.result.nextToken };
}
"""

PAGE_QUERY = (
    "query P($c: String!, $t: String) { cratesOf(colour: $c, nextToken: $t) "
    "{ items { pk colour weight } nextToken } }"
)

SEED = [
    ("crate-1", "red", 4),
    ("crate-2", "blue", 9),
    ("crate-3", "red", 7),
    ("crate-4", "blue", 1),
    ("crate-5", "red", 2),
]


def _gone_ok(undo, *codes):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _wait_s(ctx, cap):
    left = ctx.time_left() or 300.0
    return max(10.0, min(cap, left - 60.0))


def _remove_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _role_not_ready(answer):
    """True while the data source role is not yet assumable or honoured by DynamoDB."""
    for err in answer.get("errors") or []:
        kind = err.get("errorType") or ""
        text = err.get("message") or ""
        if kind == "Unauthorized" and text.startswith("Unable to assume role"):
            return True
        if kind in ("DynamoDB:AccessDeniedException", "DynamoDB:UnrecognizedClientException"):
            return True
    return False


def _graphql(ctx, url, headers, query, variables):
    """POST one operation; re-send at most 8 times while the new role propagates."""
    stop = time.monotonic() + _wait_s(ctx, 120.0)
    answer = {}
    for attempt in range(8):
        resp = requests.post(url, json={"query": query, "variables": variables},
                             headers=headers, timeout=30, verify=ctx.http_verify)
        assert resp.status_code == 200, (
            f"the GraphQL endpoint answered HTTP {resp.status_code}: {resp.text[:400]!r}")
        answer = resp.json()
        if not _role_not_ready(answer) or time.monotonic() > stop:
            return answer
        time.sleep(min(2.0 * 2 ** attempt, 10.0))
    return answer


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """The DynamoDB module's scan() builds a Scan request: through a role allowing only
    dynamodb:Scan its filtered, two-item pages together return exactly the matching items.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]
    base = "sim2real-xsvc-scanhelp-"

    table = ctx.unique_name(base)
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=tag_list,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_gone_ok(lambda: ddb.delete_table(TableName=table),
                            "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    for pk, colour, weight in SEED:
        ddb.put_item(TableName=table, Item={"pk": {"S": pk}, "colour": {"S": colour},
                                            "weight": {"N": str(weight)}})

    role = ctx.unique_name(base + "role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=tag_list,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="scan-only", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:Scan", "Resource": table_arn}]}))

    api = gql.create_graphql_api(name=ctx.unique_name(base), authenticationType="API_KEY",
                                 tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))

    built = gql.evaluate_code(
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=SCAN_CODE,
        context=json.dumps({"arguments": {"colour": "red"}}), function="request")
    assert not built.get("error"), f"evaluating the request handler failed: {built['error']!r}"
    request_obj = json.loads(built["evaluationResult"])
    assert request_obj.get("operation") == "Scan", (
        f"scan() built operation {request_obj.get('operation')!r}, expected 'Scan'")
    assert request_obj.get("limit") == 2 and request_obj.get("consistentRead") is True, (
        f"scan() dropped limit or consistentRead: {request_obj!r}")
    assert isinstance(request_obj.get("filter"), dict) and request_obj["filter"].get("expression"), (
        f"scan() built no filter expression from the filter object: {request_obj!r}")

    gql.start_schema_creation(apiId=api_id, definition=SDL.encode())
    stop = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        status = gql.get_schema_creation_status(apiId=api_id)["status"]
        if status in ("SUCCESS", "FAILED") or time.monotonic() > stop:
            break
        time.sleep(2.0)
    assert status == "SUCCESS", f"schema creation ended in {status!r}"
    gql.create_data_source(apiId=api_id, name="crates", type="AMAZON_DYNAMODB",
                           serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    gql.create_resolver(apiId=api_id, typeName="Query", fieldName="cratesOf",
                        dataSourceName="crates", code=SCAN_CODE,
                        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    api_key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    url, route = ctx.endpoint_route(api["uris"]["GRAPHQL"])
    headers = {"x-api-key": api_key, **route}

    pages = []
    token = None
    for _ in range(6):
        answer = _graphql(ctx, url, headers, PAGE_QUERY, {"c": "red", "t": token})
        assert not answer.get("errors"), f"a scan page was refused: {answer!r}"
        page = answer["data"]["cratesOf"]
        pages.append(page["items"])
        token = page["nextToken"]
        if token is None:
            break
    assert token is None, f"the scan was still paging after {len(pages)} pages: {pages!r}"

    assert all(len(items) <= 2 for items in pages), (
        f"a page returned more items than the two it may evaluate: {pages!r}")
    assert len(pages) == 3, (
        f"five items read two per page take three pages, the scan took {len(pages)}: {pages!r}")
    found = sorted((c["pk"], c["colour"], c["weight"]) for items in pages for c in items)
    want = sorted(row for row in SEED if row[1] == "red")
    assert found == want, f"the paged scan returned {found!r}, expected exactly {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

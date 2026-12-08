"""appsync-js-get-item-request-without-operation-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-get-item-request-without-operation-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """schema { query: Query }
type Badge { pk: String! holder: String level: Int }
type Query { badge(pk: String!, named: Boolean!): Badge }
"""

# Whether the request carries its operation field is the only thing the caller chooses.
GET_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const req = {
    key: util.dynamodb.toMapValues({ pk: ctx.args.pk }),
    consistentRead: true,
  };
  if (ctx.args.named) {
    req.operation = 'GetItem';
  }
  return req;
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

BADGE_QUERY = (
    "query B($pk: String!, $n: Boolean!) { badge(pk: $pk, named: $n) { pk holder level } }"
)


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


def _graphql(ctx, url, headers, variables):
    """POST the query; re-send at most 8 times while the new role propagates."""
    stop = time.monotonic() + _wait_s(ctx, 120.0)
    answer = {}
    for attempt in range(8):
        resp = requests.post(url, json={"query": BADGE_QUERY, "variables": variables},
                             headers=headers, timeout=30, verify=ctx.http_verify)
        assert resp.status_code == 200, (
            f"the GraphQL endpoint answered HTTP {resp.status_code}: {resp.text[:400]!r}")
        answer = resp.json()
        if not _role_not_ready(answer) or time.monotonic() > stop:
            return answer
        time.sleep(min(2.0 * 2 ** attempt, 10.0))
    return answer


def _only_error(answer):
    """(errorType, message) of the one GraphQL error; an answer without one raises."""
    errors = answer.get("errors") or []
    if not errors:
        raise AssertionError(f"expected the read to be refused, it answered {answer!r}")
    assert len(errors) == 1, f"expected exactly one GraphQL error, got {errors!r}"
    return errors[0].get("errorType"), errors[0].get("message")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JS GetItem request object must carry its operation field: the same request without
    it is refused with no data, while with operation 'GetItem' it reads the stored item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-getitem.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    gql = ctx.client("appsync")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]
    base = "sim2real-xsvc-getnoop-"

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
    ddb.put_item(TableName=table, Item={"pk": {"S": "badge-9"}, "holder": {"S": "oskar"},
                                        "level": {"N": "5"}})

    role = ctx.unique_name(base + "role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=tag_list,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="get-only", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn}]}))

    api = gql.create_graphql_api(name=ctx.unique_name(base), authenticationType="API_KEY",
                                 tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: gql.delete_graphql_api(apiId=api_id), "NotFoundException"))
    gql.start_schema_creation(apiId=api_id, definition=SDL.encode())
    stop = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        status = gql.get_schema_creation_status(apiId=api_id)["status"]
        if status in ("SUCCESS", "FAILED") or time.monotonic() > stop:
            break
        time.sleep(2.0)
    assert status == "SUCCESS", f"schema creation ended in {status!r}"
    gql.create_data_source(apiId=api_id, name="badges", type="AMAZON_DYNAMODB",
                           serviceRoleArn=role_arn,
                           dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    gql.create_resolver(apiId=api_id, typeName="Query", fieldName="badge",
                        dataSourceName="badges", code=GET_CODE,
                        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    api_key = gql.create_api_key(apiId=api_id)["apiKey"]["id"]
    url, route = ctx.endpoint_route(api["uris"]["GRAPHQL"])
    headers = {"x-api-key": api_key, **route}

    answer = _graphql(ctx, url, headers, {"pk": "badge-9", "n": True})
    assert not answer.get("errors"), f"the GetItem control was refused: {answer!r}"
    stored = answer["data"]["badge"]
    assert stored == {"pk": "badge-9", "holder": "oskar", "level": 5}, (
        f"the GetItem control returned {stored!r}")

    answer = _graphql(ctx, url, headers, {"pk": "badge-9", "n": False})
    got = _only_error(answer)
    want = ("Code", "Value for field '$[operation]' not found.")
    assert got == want, f"the request without an operation: expected {want!r}, got {got!r}"
    assert (answer.get("data") or {}).get("badge") is None, (
        f"the refused read still returned data: {answer.get('data')!r}")

    answer = _graphql(ctx, url, headers, {"pk": "badge-9", "n": True})
    assert not answer.get("errors"), f"GetItem after the refusal was refused: {answer!r}"
    assert answer["data"]["badge"] == stored, (
        f"GetItem after the refusal returned {answer['data']['badge']!r}, expected {stored!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

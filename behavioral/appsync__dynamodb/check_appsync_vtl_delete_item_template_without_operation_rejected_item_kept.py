"""appsync-vtl-delete-item-template-without-operation-rejected-item-kept."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from typing import Any

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-vtl-delete-item-template-without-operation-rejected-item-kept"
GROUP = "vtl-dynamodb-delete"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Query { version: String }
type Mutation {
  retire(sku: String!): String
  retireNoOperation(sku: String!): String
}
schema { query: Query mutation: Mutation }
"""

WITH_OPERATION = """{
  "version": "2018-05-29",
  "operation": "DeleteItem",
  "key": { "sku": $util.dynamodb.toDynamoDBJson($ctx.args.sku) }
}"""

# The same DeleteItem template with its required operation field left out.
WITHOUT_OPERATION = """{
  "version": "2018-05-29",
  "key": { "sku": $util.dynamodb.toDynamoDBJson($ctx.args.sku) }
}"""

RESPONSE = """#if($ctx.error)
$util.error($ctx.error.message, $ctx.error.type)
#end
$util.toJson($ctx.result.label)"""
MISSING_OPERATION = "Value for field '$[operation]' not found."


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx: Any) -> None:
    """A VTL DeleteItem template must name its operation: without it the mutation is refused and
    the item stays, while the same template naming DeleteItem removes it and returns the old item.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/dynamodb-deleteitem.html
    """
    ddb, iam, appsync = ctx.client("dynamodb"), ctx.client("iam"), ctx.client("appsync")
    table, table_arn = _sku_table(ctx, ddb)
    role_arn = _role_for(ctx, iam, table_arn)
    api_id, endpoint = _iam_graphql_api(ctx, appsync)
    appsync.create_data_source(apiId=api_id, name="catalog", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="catalog"),
                             "NotFoundException"))
    _vtl_field(ctx, appsync, api_id, "retire", WITH_OPERATION)
    _vtl_field(ctx, appsync, api_id, "retireNoOperation", WITHOUT_OPERATION)

    sku = ctx.unique_name("sku-")
    label = f"label {sku}"
    ddb.put_item(TableName=table, Item={"sku": {"S": sku}, "label": {"S": label}})

    def row() -> dict[str, Any]:
        return ddb.get_item(TableName=table, Key={"sku": {"S": sku}}, ConsistentRead=True).get("Item", {})

    no_op = _send_once_authorized(ctx, endpoint, "mutation R($s: String!) { retireNoOperation(sku: $s) }",
                                  {"s": sku})
    errors = no_op.get("errors") or []
    assert len(errors) == 1, f"a DeleteItem template without an operation was not refused once: {no_op!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    assert got == ('MappingTemplate', MISSING_OPERATION), f"a DeleteItem template without an operation answered {got!r}"
    assert (no_op.get("data") or {}).get("retireNoOperation") is None, (
        f"the refused template still answered data {no_op.get('data')!r}")
    assert row().get("label") == {"S": label}, f"the refused template changed the item: {row()!r}"

    named = _send_once_authorized(ctx, endpoint, "mutation R($s: String!) { retire(sku: $s) }", {"s": sku})
    assert not named.get("errors"), f"the DeleteItem template naming its operation answered {named!r}"
    assert named["data"]["retire"] == label, f"the DeleteItem template returned {named['data']!r}"
    assert row() == {}, f"the DeleteItem template left the item {row()!r}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sku_table(ctx: Any, ddb: Any) -> tuple[str, str]:
    """An on-demand table keyed by the string ``sku``."""
    name = ctx.unique_name("sim2real-xsvc-delop-")
    desc = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name, desc["TableArn"]


def _role_for(ctx: Any, iam: Any, table_arn: str) -> str:
    """A role AppSync assumes that may only DeleteItem on the one table."""
    name = ctx.unique_name("sim2real-xsvc-delop-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["dynamodb:DeleteItem"], "Resource": table_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="retire", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="retire"),
                             "NoSuchEntity"))
    return arn


def _iam_graphql_api(ctx: Any, appsync: Any) -> tuple[str, str]:
    """An AWS_IAM GraphQL API whose schema build has finished."""
    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-delop-api-"),
                                     authenticationType="AWS_IAM", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    status: dict[str, Any] = {}
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            return api_id, api["uris"]["GRAPHQL"]
        assert status["status"] != "FAILED", f"schema build failed: {status.get('details')!r}"
        time.sleep(2)
    raise AssertionError(f"schema build did not finish: {status!r}")


def _vtl_field(ctx: Any, appsync: Any, api_id: str, field: str, request_template: str) -> None:
    """A VTL unit resolver for Mutation.``field`` on the catalog data source."""
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field,
                            dataSourceName="catalog", kind="UNIT",
                            requestMappingTemplate=request_template, responseMappingTemplate=RESPONSE)
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName=field),
        "NotFoundException"))


def _post(ctx: Any, endpoint: str, query: str, variables: dict[str, Any]) -> dict[str, Any]:
    """One SigV4-signed GraphQL POST to the published endpoint, its JSON answer."""
    url = ctx.endpoint_url(endpoint)
    body = json.dumps({"query": query, "variables": variables})
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    signed = AWSRequest(method="POST", url=url, data=body, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(signed)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    req = urllib.request.Request(url, data=body.encode(), method="POST", headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return {"httpStatus": exc.code, **json.loads(exc.read() or b"{}")}


def _send_once_authorized(ctx: Any, endpoint: str, query: str, variables: dict[str, Any]) -> dict[str, Any]:
    """The request, sent again while the new role is not yet assumable or authorized."""
    answer: dict[str, Any] = {}
    for attempt in range(8):
        answer = _post(ctx, endpoint, query, variables)
        kinds = {e.get("errorType") for e in answer.get("errors") or []}
        if not kinds & {"Unauthorized", "DynamoDB:AccessDeniedException"}:
            return answer
        time.sleep(min(2 * 2 ** attempt, 15))
    return answer


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

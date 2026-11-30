"""appsync-delete-custom-handler-retry-with-stale-condition-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-delete-custom-handler-retry-with-stale-condition-rejected"
GROUP = "dynamodb-resolver"
SERVICES = ["appsync", "dynamodb", "lambda"]

_SCHEMA = """
type Query { ping: String }
type Mutation { discard(pk: ID!, expected: Int!, plan: String!): String }
schema { query: Query mutation: Mutation }
"""
_MUTATION = "mutation D($k: ID!, $e: Int!, $p: String!) { discard(pk: $k, expected: $e, plan: $p) }"
_RESOLVER = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'DeleteItem',
    key: util.dynamodb.toMapValues({ pk: ctx.args.pk }),
    condition: {
      expression: '#rev = :rev',
      expressionNames: { '#rev': 'rev' },
      expressionValues: util.dynamodb.toMapValues({ ':rev': ctx.args.expected }),
      conditionalCheckFailedHandler: { strategy: 'Custom', lambdaArn: '__HANDLER__' },
    },
  };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result ? ctx.result.pk : null;
}
"""
# The handler retries the delete: under plan "current" with the revision the item holds now,
# under any other plan with the same stale revision the request carried.
_HANDLER = """
def handler(event, context):
    mapping = event["requestMapping"]["condition"]
    if event["arguments"]["plan"] == "current":
        values = {":rev": event["currentValue"]["rev"]}
    else:
        values = mapping["expressionValues"]
    return {
        "action": "retry",
        "retryMapping": {
            "condition": {
                "expression": mapping["expression"],
                "expressionNames": mapping["expressionNames"],
                "expressionValues": values,
            }
        },
    }
"""


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _trust(service: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
            ],
        }
    )


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _drop_function(lam, name: str) -> None:
    lam.delete_function(FunctionName=name)
    deadline = time.monotonic() + 60
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        assert time.monotonic() < deadline, f"function {name!r} still present after its delete"
        time.sleep(2)


def _zip_handler() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("retry_handler.py", _HANDLER)
    return buf.getvalue()


def _make_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the handler, retrying while Lambda cannot yet assume the new execution role."""
    pause = 2.0
    for attempt in range(9):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="retry_handler.handler",
                Code={"ZipFile": _zip_handler()},
                Timeout=10,
                MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A role not yet assumable by Lambda is refused as InvalidParameterValueException.
            other_error = exc.response["Error"]["Code"] != "InvalidParameterValueException"
            if other_error or attempt == 8 or (ctx.time_left() or 300.0) < pause + 90.0:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _schema_done(ctx, appsync, api_id: str) -> None:
    """Poll the schema build until it succeeds; a FAILED build fails the check."""
    deadline = time.monotonic() + max(30.0, min(180.0, (ctx.time_left() or 180.0) - 60.0))
    while True:
        st = appsync.get_schema_creation_status(apiId=api_id)
        if st["status"] in ("SUCCESS", "ACTIVE"):
            return
        assert st["status"] != "FAILED", f"schema build failed: {st.get('details')!r}"
        assert time.monotonic() < deadline, f"schema build still {st['status']!r}"
        time.sleep(2)


def _role_not_ready(error: dict) -> bool:
    """A GraphQL error AppSync answers while a just-created service role is not yet usable."""
    if error.get("errorType") in {"Unauthorized", "UnauthorizedException", "DynamoDB:AccessDeniedException", "Lambda:AccessDeniedException"}:
        return True
    # Credentials of a role IAM has not finished propagating are refused as an invalid token.
    return "security token included in the request is invalid" in error.get("message", "")


def _discard(ctx, url: str, api_key: str, pk: str, expected: int, plan: str) -> dict:
    resp = requests.post(
        ctx.endpoint_url(url),
        json={"query": _MUTATION, "variables": {"k": pk, "e": expected, "p": plan}},
        headers={"x-api-key": api_key},
        timeout=30,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _discard_when_role_usable(ctx, url: str, api_key: str, pk: str, expected: int, plan: str) -> dict:
    """The first mutation, sent again while AppSync cannot yet use the role it was just given."""
    pause = 2.0
    body: dict = {}
    for _ in range(9):
        body = _discard(ctx, url, api_key, pk, expected, plan)
        if not any(_role_not_ready(e) for e in body.get("errors") or []):
            return body
        if (ctx.time_left() or 300.0) < pause + 60.0:
            break
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    return body


def _read(ddb, table: str, pk: str) -> dict | None:
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


@tags(
    "axis:rejection",
    "cap:c2",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A DeleteItem whose condition fails under the Custom strategy is retried with the condition
    the Lambda handler returns: a retry that still fails is rejected and the item kept, while a
    retry naming the current revision deletes the item.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-condition-expressions.html
    """
    appsync = ctx.client("appsync")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    table = ctx.unique_name("sim2real-xsvc-dretry-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    kept_item = {"pk": {"S": "doc-a"}, "rev": {"N": "7"}}
    retried_item = {"pk": {"S": "doc-b"}, "rev": {"N": "7"}}
    for item in (kept_item, retried_item):
        ddb.put_item(TableName=table, Item=item)

    # The handler's role carries no policy: it only computes an answer.
    fn_role = ctx.unique_name("sim2real-xsvc-dretry-fn-")[:64]
    fn_role_arn = iam.create_role(
        RoleName=fn_role,
        AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, fn_role), "NoSuchEntity"))
    fn_name = ctx.unique_name("sim2real-xsvc-dretry-")[:64]
    ctx.on_cleanup(_teardown(lambda: _drop_function(lam, fn_name), "ResourceNotFoundException"))
    fn_arn = _make_function(ctx, lam, fn_name, fn_role_arn)

    ds_role = ctx.unique_name("sim2real-xsvc-dretry-ds-")[:64]
    ds_role_arn = iam.create_role(
        RoleName=ds_role,
        AssumeRolePolicyDocument=_trust("appsync.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, ds_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=ds_role,
        PolicyName="delete-and-decide",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["dynamodb:DeleteItem", "dynamodb:GetItem"],
                        "Resource": table_arn,
                    },
                    {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
                ],
            }
        ),
    )

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-dretry-api-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    _schema_done(ctx, appsync, api_id)

    source = ctx.unique_name("sim2real_dretry_ds_").replace("-", "_")
    appsync.create_data_source(
        apiId=api_id,
        name=source,
        type="AMAZON_DYNAMODB",
        serviceRoleArn=ds_role_arn,
        dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException")
    )
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="discard",
        dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_RESOLVER.replace("__HANDLER__", fn_arn),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="discard"),
            "NotFoundException",
        )
    )
    api_key = appsync.create_api_key(apiId=api_id, description="sim2real custom retry")["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_api_key(apiId=api_id, id=api_key), "NotFoundException")
    )
    uris = api.get("uris") or {}
    assert "GRAPHQL" in uris, f"the API published no GRAPHQL address: {sorted(uris)!r}"
    url = uris["GRAPHQL"]

    stale = _discard_when_role_usable(ctx, url, api_key, "doc-a", 1, "same")
    assert stale.get("data") == {"discard": None}, f"the rejected delete returned {stale.get('data')!r}"
    errors = stale.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error for the failed retry, got {errors!r}"
    # AppSync appends the DynamoDB service, status and request id in parentheses.
    message = errors[0].get("message", "").split(" (Service: ")[0]
    assert (errors[0].get("errorType"), message) == (
        "DynamoDB:ConditionalCheckFailedException",
        "The conditional request failed",
    ), f"the failed retry surfaced {errors[0].get('errorType')!r}: {message!r}"
    assert _read(ddb, table, "doc-a") == kept_item, (
        f"the rejected delete changed the item: {_read(ddb, table, 'doc-a')!r}"
    )

    current = _discard(ctx, url, api_key, "doc-b", 1, "current")
    assert not current.get("errors"), f"the retried delete reported errors: {current.get('errors')!r}"
    assert current.get("data") == {"discard": "doc-b"}, f"the retried delete returned {current.get('data')!r}"
    assert _read(ddb, table, "doc-b") is None, "the delete retried with the current revision left the item"

    direct = _discard(ctx, url, api_key, "doc-a", 7, "same")
    assert not direct.get("errors"), f"the delete with a matching revision failed: {direct.get('errors')!r}"
    assert direct.get("data") == {"discard": "doc-a"}, f"the matching delete returned {direct.get('data')!r}"
    assert _read(ddb, table, "doc-a") is None, "the delete with a matching revision left the item"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

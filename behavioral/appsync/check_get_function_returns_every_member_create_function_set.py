"""get-function-returns-every-member-create-function-set."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-function-returns-every-member-create-function-set"
GROUP = "representation"
SERVICES = ["appsync"]

_HANDLER = "def handler(event, context):\n    return event\n"

_VTL_REQUEST = (
    '{"version": "2018-05-29", "operation": "GetItem", '
    '"key": {"pk": $util.dynamodb.toDynamoDBJson($ctx.args.pk)}}'
)
_VTL_RESPONSE = "$util.toJson($ctx.result)"

_JS_SOURCE = (
    "export function request(ctx) {\n"
    "  return { operation: 'BatchInvoke', payload: ctx.args };\n"
    "}\n"
    "export function response(ctx) {\n"
    "  return ctx.result;\n"
    "}\n"
)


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


def _role(ctx, iam, prefix: str, principal: str, inline: dict | None = None) -> str:
    """A role ``principal`` may assume, with an optional inline policy; its delete is registered."""
    name = ctx.unique_name(prefix)[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName="invoke", PolicyDocument=json.dumps(inline))
        ctx.on_cleanup(
            _teardown(
                lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke"), "NoSuchEntity"
            )
        )
    return arn


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _lambda_function(ctx, lam, role_arn: str) -> str:
    """A Lambda function the data source targets, created once the new role is assumable."""
    name = ctx.unique_name("sim2real-fnmembers-target-")[:64]
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": _zip()},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role can take seconds before Lambda may assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _table(ctx, ddb, prefix: str, *keys: str) -> tuple[str, str]:
    """An on-demand table keyed by ``keys`` (hash, then range); its delete waits until it is gone."""
    name = ctx.unique_name(prefix)
    arn = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in keys],
        KeySchema=[
            {"AttributeName": k, "KeyType": kind} for k, kind in zip(keys, ("HASH", "RANGE"))
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]

    def drop() -> None:
        ddb.delete_table(TableName=name)
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
        )

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name, arn


def _compare(ctx, api_id: str, spec: dict, read: dict, created: dict) -> None:
    """Every member ``spec`` set reads back unchanged; the identity members match the create."""
    for member, sent in spec.items():
        assert member in read, f"GetFunction of {spec['name']!r} omits {member!r}, which the create set"
        assert read[member] == sent, (
            f"{spec['name']!r}.{member}: created as {sent!r}, GetFunction returned {read[member]!r}"
        )
    assert read["functionId"] == created["functionId"], (
        f"{spec['name']!r}: GetFunction returned a different functionId than the create"
    )
    want_arn = (
        f"arn:aws:appsync:{ctx.region}:{ctx.account}:apis/{api_id}/functions/{created['functionId']}"
    )
    assert read["functionArn"] == want_arn, (
        f"{spec['name']!r}: functionArn is not apis/<api>/functions/<id> in this account and "
        f"region; it has {read['functionArn'].count('/')} path separator(s)"
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetFunction returns every member CreateFunction set, value for value: a DynamoDB VTL
    function's templates, version and sync settings, and a Lambda JS function's runtime, code and
    batch size.
    """
    appsync = ctx.client("appsync")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    ddb = ctx.client("dynamodb")

    exec_role = _role(ctx, iam, "sim2real-fnm-exec-", "lambda.amazonaws.com")
    target_arn = _lambda_function(ctx, lam, exec_role)
    table_name, table_arn = _table(ctx, ddb, "sim2real-fnmembers-base-", "pk")
    # A versioned data source records every write in a delta table keyed ds_pk/ds_sk.
    delta_name, delta_arn = _table(ctx, ddb, "sim2real-fnmembers-delta-", "ds_pk", "ds_sk")
    service_role = _role(
        ctx,
        iam,
        "sim2real-fnm-ds-",
        "appsync.amazonaws.com",
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": target_arn},
                {
                    "Effect": "Allow",
                    "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query"],
                    "Resource": [table_arn, delta_arn],
                },
            ],
        },
    )

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-fnmembers-"),
        authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )
    appsync.create_data_source(
        apiId=api_id,
        name="batchTarget",
        type="AWS_LAMBDA",
        serviceRoleArn=service_role,
        lambdaConfig={"lambdaFunctionArn": target_arn},
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name="batchTarget"),
            "NotFoundException",
        )
    )
    appsync.create_data_source(
        apiId=api_id,
        name="itemTable",
        type="AMAZON_DYNAMODB",
        serviceRoleArn=service_role,
        dynamodbConfig={
            "tableName": table_name,
            "awsRegion": ctx.region,
            "versioned": True,
            "deltaSyncConfig": {
                "baseTableTTL": 60,
                "deltaSyncTableName": delta_name,
                "deltaSyncTableTTL": 30,
            },
        },
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name="itemTable"),
            "NotFoundException",
        )
    )

    vtl_spec = {
        "name": "templatedStep",
        "description": "sim2real VTL step",
        "dataSourceName": "itemTable",
        "requestMappingTemplate": _VTL_REQUEST,
        "responseMappingTemplate": _VTL_RESPONSE,
        "functionVersion": "2018-05-29",
        "syncConfig": {"conflictHandler": "OPTIMISTIC_CONCURRENCY", "conflictDetection": "VERSION"},
    }
    js_spec = {
        "name": "scriptedStep",
        "description": "sim2real JS step",
        "dataSourceName": "batchTarget",
        "runtime": {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        "code": _JS_SOURCE,
        "maxBatchSize": 7,
    }

    reads = {}
    for spec in (vtl_spec, js_spec):
        created = appsync.create_function(apiId=api_id, **spec)["functionConfiguration"]
        ctx.on_cleanup(
            _teardown(
                lambda fid=created["functionId"]: appsync.delete_function(
                    apiId=api_id, functionId=fid
                ),
                "NotFoundException",
            )
        )
        read = appsync.get_function(apiId=api_id, functionId=created["functionId"])[
            "functionConfiguration"
        ]
        _compare(ctx, api_id, spec, read, created)
        reads[spec["name"]] = read

    vtl = reads["templatedStep"]
    assert "runtime" not in vtl and "code" not in vtl, (
        f"a VTL function reads back with JS members it was never given: "
        f"{ {k: vtl[k] for k in ('runtime', 'code') if k in vtl}!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

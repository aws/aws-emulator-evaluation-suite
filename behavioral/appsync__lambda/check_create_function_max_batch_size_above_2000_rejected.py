"""create-function-max-batch-size-above-2000-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-max-batch-size-above-2000-rejected"
GROUP = "functions"
SERVICES = ["appsync", "lambda"]

_JS_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
_JS_CODE = (
    "export function request(ctx) {\n"
    "  return { operation: 'BatchInvoke', payload: { id: ctx.source.id } };\n"
    "}\n"
    "export function response(ctx) { return ctx.result; }\n"
)
_HANDLER = "def handler(event, context):\n    return [{'data': e} for e in event]\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx, iam, principal: str, inline: dict | None) -> str:
    """A role ``principal`` may assume, with an optional inline policy; teardown registered."""
    name = ctx.unique_name("sim2real-fnbatch-")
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
    if inline:
        iam.put_role_policy(RoleName=name, PolicyName="invoke", PolicyDocument=json.dumps(inline))
        ctx.on_cleanup(
            _teardown(
                lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke"), "NoSuchEntity"
            )
        )
    return arn


def _lambda_function(ctx, lam, role_arn: str) -> str:
    """A Python function the data source points at; retried while the new role propagates."""
    name = ctx.unique_name("sim2real-fnbatch-")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": buf.getvalue()},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))  # IAM propagation exposes no condition to poll
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )
    return arn


def _new_function(ctx, appsync, api_id: str, fn_name: str, source: str, batch: int) -> dict:
    fn = appsync.create_function(
        apiId=api_id,
        name=fn_name,
        dataSourceName=source,
        runtime=_JS_RUNTIME,
        code=_JS_CODE,
        maxBatchSize=batch,
    )["functionConfiguration"]
    ctx.on_cleanup(
        _teardown(
            lambda fid=fn["functionId"]: appsync.delete_function(apiId=api_id, functionId=fid),
            "NotFoundException",
        )
    )
    return fn


def _refused(ctx, appsync, api_id: str, fn_name: str, source: str, batch: int) -> tuple:
    try:
        fn = _new_function(ctx, appsync, api_id, fn_name, source, batch)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"maxBatchSize {batch} on {source!r} was accepted as {fn['name']!r}")


def _function_names(appsync, api_id: str) -> set[str]:
    names: set[str] = set()
    for page in appsync.get_paginator("list_functions").paginate(apiId=api_id):
        names.update(f["name"] for f in page["functions"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On a Lambda data source CreateFunction refuses maxBatchSize 2001 and stores nothing, yet
    accepts 2000, the top of the range; a NONE data source refuses any batch size above 0.
    """
    appsync, iam, lam = ctx.client("appsync"), ctx.client("iam"), ctx.client("lambda")

    exec_role = _role(ctx, iam, "lambda.amazonaws.com", None)
    target_arn = _lambda_function(ctx, lam, exec_role)
    invoke_policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": target_arn}],
    }
    source_role = _role(ctx, iam, "appsync.amazonaws.com", invoke_policy)

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-fnbatch-"),
        authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )
    appsync.create_data_source(
        apiId=api_id,
        name="batched",
        type="AWS_LAMBDA",
        serviceRoleArn=source_role,
        lambdaConfig={"lambdaFunctionArn": target_arn},
    )
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_data_source(apiId=api_id, name="batched"), "NotFoundException")
    )
    appsync.create_data_source(apiId=api_id, name="passthrough", type="NONE")
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name="passthrough"),
            "NotFoundException",
        )
    )

    over = _refused(ctx, appsync, api_id, "oversized_batch", "batched", 2001)
    assert over == (
        "BadRequestException",
        "Invalid value for maxBatchSize. Must be between 0 and 2000 (inclusive)",
    ), f"maxBatchSize 2001 on a Lambda data source was refused with {over!r}"

    unbatched = _refused(ctx, appsync, api_id, "unbatchable", "passthrough", 2000)
    assert unbatched == (
        "BadRequestException",
        "maxBatchSize is not supported for this data source.",
    ), f"maxBatchSize 2000 on a NONE data source was refused with {unbatched!r}"

    names = _function_names(appsync, api_id)
    assert names == set(), f"refused creates left functions {sorted(names)!r}"

    top = _new_function(ctx, appsync, api_id, "largest_batch", "batched", 2000)
    read = appsync.get_function(apiId=api_id, functionId=top["functionId"])["functionConfiguration"]
    assert (read["maxBatchSize"], read["dataSourceName"]) == (2000, "batched"), (
        f"GetFunction returned maxBatchSize {read.get('maxBatchSize')!r} on "
        f"{read.get('dataSourceName')!r}"
    )
    names = _function_names(appsync, api_id)
    assert names == {"largest_batch"}, f"ListFunctions returned {sorted(names)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""create-channel-namespace-unknown-lambda-invoke-type-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-channel-namespace-unknown-lambda-invoke-type-rejected"
GROUP = "channel-namespace"
SERVICES = ["appsync"]

_AUTH = [{"authType": "AWS_IAM"}]
_HANDLER = "def handler(event, context):\n    return {}\n"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused, but AWS accepted it: {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _until_role_usable(fn):
    """Retry ``fn`` while a just-created role has not yet propagated to the calling service."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] in ("InvalidParameterValueException", "AccessDeniedException")
            if not propagating or attempt == 9:
                raise
            time.sleep(min(2**attempt, 15))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DIRECT handler whose Lambda integration names an invokeType outside REQUEST_RESPONSE and
    EVENT is refused with ValidationException and no namespace exists, while REQUEST_RESPONSE on
    the same data source creates one that reads back with that invokeType.
    """
    appsync = ctx.client("appsync")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    role = ctx.unique_name("sim2real-nsinvoke-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": ["lambda.amazonaws.com", "appsync.amazonaws.com"]},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-nsinvoke-fn-")
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    iam.put_role_policy(
        RoleName=role,
        PolicyName="invoke-own-function",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}
            ],
        }),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="invoke-own-function"),
            "NoSuchEntity",
        )
    )

    _until_role_usable(
        lambda: lam.create_function(
            FunctionName=fn_name,
            Runtime="python3.13",
            Role=role_arn,
            Handler="index.handler",
            Code={"ZipFile": _zip()},
            Tags={"sim2real": CHECK},
        )
    )
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException")
    )

    api_id = appsync.create_api(
        name=ctx.unique_name("sim2real-nsinvoke-api-"),
        eventConfig={
            "authProviders": _AUTH,
            "connectionAuthModes": _AUTH,
            "defaultPublishAuthModes": _AUTH,
            "defaultSubscribeAuthModes": _AUTH,
        },
        tags={"sim2real": CHECK},
    )["api"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))

    source = "own_function"
    _until_role_usable(
        lambda: appsync.create_data_source(
            apiId=api_id,
            name=source,
            type="AWS_LAMBDA",
            lambdaConfig={"lambdaFunctionArn": fn_arn},
            serviceRoleArn=role_arn,
        )
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"
        )
    )

    def handlers(invoke_type: str) -> dict:
        integration = {"dataSourceName": source, "lambdaConfig": {"invokeType": invoke_type}}
        return {"onPublish": {"behavior": "DIRECT", "integration": integration}}

    namespace = "orders"
    code, message = _refusal(
        lambda: appsync.create_channel_namespace(
            apiId=api_id, name=namespace, handlerConfigs=handlers("SYNC")
        )
    )
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'handlerConfigs.onPublish.integration."
        "lambdaConfig.invokeType' failed to satisfy constraint: Member must satisfy enum value "
        "set: [REQUEST_RESPONSE, EVENT]",
    )
    assert (code, message) == expected, (
        f"invokeType SYNC gave {(code, message)!r}, want {expected!r}"
    )
    gone = _refusal(lambda: appsync.get_channel_namespace(apiId=api_id, name=namespace))
    assert gone == ("NotFoundException", "Channel namespace not found."), (
        f"after the refusal GetChannelNamespace gave {gone!r}, expected the namespace to be absent"
    )

    appsync.create_channel_namespace(
        apiId=api_id, name=namespace, handlerConfigs=handlers("REQUEST_RESPONSE")
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_channel_namespace(apiId=api_id, name=namespace),
            "NotFoundException",
        )
    )
    read = appsync.get_channel_namespace(apiId=api_id, name=namespace)["channelNamespace"]
    on_publish = read["handlerConfigs"]["onPublish"]
    assert on_publish["integration"] == {
        "dataSourceName": source, "lambdaConfig": {"invokeType": "REQUEST_RESPONSE"}
    }, f"the stored onPublish integration is {on_publish['integration']!r}"
    assert on_publish["behavior"] == "DIRECT", f"stored behavior is {on_publish['behavior']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

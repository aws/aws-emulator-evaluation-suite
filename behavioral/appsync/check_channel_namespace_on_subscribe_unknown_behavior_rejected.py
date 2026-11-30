"""channel-namespace-on-subscribe-unknown-behavior-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "channel-namespace-on-subscribe-unknown-behavior-rejected"
GROUP = "channel-namespace"
SERVICES = ["appsync"]

_IAM = [{"authType": "AWS_IAM"}]
_EVENT_AUTH = {
    "authProviders": _IAM,
    "connectionAuthModes": _IAM,
    "defaultPublishAuthModes": _IAM,
    "defaultSubscribeAuthModes": _IAM,
}
_HANDLER = "def handler(event, context):\n    return None\n"


def _undo(fn, *missing: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _trust(principal: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    })


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _purge_log_group(logs, group: str, clean_reads: int = 3, budget_s: float = 120.0) -> None:
    """Delete ``group`` until consecutive reads find it absent; raise if it keeps returning."""
    stop = time.monotonic() + budget_s
    absent = 0
    while absent < clean_reads:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            absent = 0
            _undo(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")()
        else:
            absent += 1
        if absent < clean_reads:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {group} still reappearing after {budget_s}s")
            time.sleep(4)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _create_function(lam, **kwargs) -> str:
    """CreateFunction, retried while a just-created execution role is not yet assumable."""
    for attempt in range(8):
        try:
            return lam.create_function(**kwargs)["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("CreateFunction retries exhausted")


def _error(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateChannelNamespace refuses an onSubscribe handler behavior outside CODE and DIRECT and
    creates no namespace; the same request with behavior DIRECT on the Lambda source succeeds.
    """
    appsync = ctx.client("appsync")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    label = [{"Key": "sim2real", "Value": CHECK}]

    exec_role = ctx.unique_name("sim2real-nsfn-")
    exec_arn = iam.create_role(
        RoleName=exec_role, AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"), Tags=label
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _drop_role(iam, exec_role), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-nsfn-")
    ctx.on_cleanup(lambda: _purge_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _create_function(
        lam, FunctionName=fn_name, Runtime="python3.13", Role=exec_arn, Handler="index.handler",
        Code={"ZipFile": _zip(_HANDLER)}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=fn_name),
                         "ResourceNotFoundException"))

    invoke_role = ctx.unique_name("sim2real-nsds-")
    invoke_arn = iam.create_role(
        RoleName=invoke_role, AssumeRolePolicyDocument=_trust("appsync.amazonaws.com"), Tags=label
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _drop_role(iam, invoke_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=invoke_role, PolicyName="invoke",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                           "Resource": fn_arn}],
        }),
    )

    api_id = appsync.create_api(
        name=ctx.unique_name("sim2real-nsbeh-"), eventConfig=_EVENT_AUTH, tags={"sim2real": CHECK}
    )["api"]["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))

    source = "subscribe_fn"
    appsync.create_data_source(
        apiId=api_id, name=source, type="AWS_LAMBDA",
        lambdaConfig={"lambdaFunctionArn": fn_arn}, serviceRoleArn=invoke_arn,
    )
    ctx.on_cleanup(_undo(lambda: appsync.delete_data_source(apiId=api_id, name=source),
                         "NotFoundException"))

    # The unique-name suffix is lowercase hex, so this name ends in an alphanumeric character.
    namespace = "subs" + ctx.unique_name("")[:8]

    def handlers(behavior: str) -> dict:
        return {"onSubscribe": {"behavior": behavior, "integration": {"dataSourceName": source}}}

    refused = _error(lambda: appsync.create_channel_namespace(
        apiId=api_id, name=namespace, handlerConfigs=handlers("STREAM")
    ))
    assert refused == (
        "ValidationException",
        "1 validation error detected: Value at 'handlerConfigs.onSubscribe.behavior' failed to "
        "satisfy constraint: Member must satisfy enum value set: [DIRECT, CODE]",
    ), f"onSubscribe behavior STREAM was refused with {refused!r}"
    absent = _error(lambda: appsync.get_channel_namespace(apiId=api_id, name=namespace))
    assert absent == ("NotFoundException", "Channel namespace not found."), (
        f"after the refusal GetChannelNamespace answered {absent!r}"
    )

    appsync.create_channel_namespace(
        apiId=api_id, name=namespace, handlerConfigs=handlers("DIRECT")
    )
    ctx.on_cleanup(_undo(lambda: appsync.delete_channel_namespace(apiId=api_id, name=namespace),
                         "NotFoundException"))
    stored = appsync.get_channel_namespace(apiId=api_id, name=namespace)["channelNamespace"]
    on_subscribe = stored["handlerConfigs"]["onSubscribe"]
    assert on_subscribe == {"behavior": "DIRECT", "integration": {"dataSourceName": source}}, (
        f"GetChannelNamespace holds onSubscribe {on_subscribe!r}, expected DIRECT on {source!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

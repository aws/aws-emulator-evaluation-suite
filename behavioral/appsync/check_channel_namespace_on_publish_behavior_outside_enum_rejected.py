"""channel-namespace-on-publish-behavior-outside-enum-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "channel-namespace-on-publish-behavior-outside-enum-rejected"
GROUP = "channel-namespace"
SERVICES = ["appsync"]

_AUTH = [{"authType": "API_KEY"}]
_HANDLER_SOURCE = "def handler(event, context):\n    return {'events': event.get('events', [])}\n"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 120.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _role(ctx, iam, principal: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-ns-behav-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    return name, arn


def _with_role_retry(call, code: str):
    """Retry ``call`` while it answers ``code`` because a fresh role has not propagated yet."""
    delay = 2.0
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER_SOURCE)
    return buf.getvalue()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An onPublish handler whose behavior is neither CODE nor DIRECT is refused and no namespace
    exists afterwards, while the same handler with behavior DIRECT is stored as sent.
    """
    appsync = ctx.client("appsync")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    exec_role, exec_arn = _role(ctx, iam, "lambda.amazonaws.com")
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=exec_role), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-ns-behav-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _with_role_retry(lambda: lam.create_function(
        FunctionName=fn_name, Runtime="python3.13", Role=exec_arn, Handler="index.handler",
        Code={"ZipFile": _zip()}, Tags={"sim2real": CHECK},
    ), "InvalidParameterValueException")["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))

    ds_role, ds_role_arn = _role(ctx, iam, "appsync.amazonaws.com")
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=ds_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=ds_role, PolicyName="invoke",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}]}),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=ds_role, PolicyName="invoke"),
                             "NoSuchEntity"))

    api_id = appsync.create_api(
        name=ctx.unique_name("sim2real-ns-behav-api-"),
        eventConfig={"authProviders": _AUTH, "connectionAuthModes": _AUTH,
                     "defaultPublishAuthModes": _AUTH, "defaultSubscribeAuthModes": _AUTH},
        tags={"sim2real": CHECK},
    )["api"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))

    ds_name = ctx.unique_name("sim2real_fn_source_").replace("-", "_")
    _with_role_retry(lambda: appsync.create_data_source(
        apiId=api_id, name=ds_name, type="AWS_LAMBDA",
        lambdaConfig={"lambdaFunctionArn": fn_arn}, serviceRoleArn=ds_role_arn,
    ), "BadRequestException")
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name=ds_name),
                             "NotFoundException"))

    refused_ns = ctx.unique_name("sim2real-refused-")
    code, message = _refusal(lambda: appsync.create_channel_namespace(
        apiId=api_id, name=refused_ns,
        handlerConfigs={"onPublish": {"behavior": "PASSTHROUGH",
                                      "integration": {"dataSourceName": ds_name}}},
    ))
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_channel_namespace(apiId=api_id, name=refused_ns), "NotFoundException"))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value at 'handlerConfigs.onPublish.behavior' "
        "failed to satisfy constraint: Member must satisfy enum value set: [DIRECT, CODE]",
    ), f"an unknown onPublish behavior was answered {code!r}: {message!r}"

    gone_code, _ = _refusal(lambda: appsync.get_channel_namespace(apiId=api_id, name=refused_ns))
    assert gone_code == "NotFoundException", (
        f"reading the refused namespace answered {gone_code!r} instead of NotFoundException"
    )

    stored_ns = ctx.unique_name("sim2real-direct-")
    appsync.create_channel_namespace(
        apiId=api_id, name=stored_ns,
        handlerConfigs={"onPublish": {"behavior": "DIRECT",
                                      "integration": {"dataSourceName": ds_name}}},
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_channel_namespace(apiId=api_id, name=stored_ns), "NotFoundException"))

    names = set()
    token = None
    while True:
        page = appsync.list_channel_namespaces(apiId=api_id, **({"nextToken": token} if token else {}))
        names.update(ns["name"] for ns in page["channelNamespaces"])
        token = page.get("nextToken")
        if not token:
            break
    assert names == {stored_ns}, (
        f"the API lists namespaces {sorted(names)!r}; only the DIRECT one should exist"
    )

    on_publish = appsync.get_channel_namespace(
        apiId=api_id, name=stored_ns)["channelNamespace"]["handlerConfigs"]["onPublish"]
    assert on_publish["behavior"] == "DIRECT", f"stored behavior is {on_publish['behavior']!r}"
    assert on_publish["integration"]["dataSourceName"] == ds_name, (
        f"stored integration is {on_publish['integration']!r}, expected data source {ds_name!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

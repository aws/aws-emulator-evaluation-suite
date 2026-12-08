"""on-subscribe-lambda-invoke-type-outside-enum-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "on-subscribe-lambda-invoke-type-outside-enum-rejected"
GROUP = "channel-namespace"
SERVICES = ["appsync"]

_KEY_AUTH = [{"authType": "API_KEY"}]
_SUBSCRIBE_HANDLER = "def handler(event, context):\n    return None\n"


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call was accepted: {answer!r}")


def _until_role_usable(call, propagation_code: str):
    """Retry ``call`` a bounded number of times while a new role answers ``propagation_code``."""
    pause = 2.0
    for attempt in range(1, 9):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != propagation_code or attempt == 8:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 10.0)
    raise AssertionError("role retry loop ended without an answer")


def _trusting(principal: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]})


def _handler_zip() -> bytes:
    payload = io.BytesIO()
    with zipfile.ZipFile(payload, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("subscribe.py", _SUBSCRIBE_HANDLER)
    return payload.getvalue()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An onSubscribe direct Lambda invokeType of SYNCHRONOUS or lowercase event is refused against
    the enum [REQUEST_RESPONSE, EVENT] and creates no namespace; REQUEST_RESPONSE and EVENT on the
    same data source are both stored.
    """
    appsync = ctx.client("appsync")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    lambda_role = ctx.unique_name("sim2real-subinv-fnrole-")
    iam.create_role(RoleName=lambda_role, AssumeRolePolicyDocument=_trusting("lambda.amazonaws.com"),
                    Tags=marker)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=lambda_role), "NoSuchEntity"))
    lambda_role_arn = iam.get_role(RoleName=lambda_role)["Role"]["Arn"]

    function = ctx.unique_name("sim2real-subinv-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{function}"))
    function_arn = _until_role_usable(lambda: lam.create_function(
        FunctionName=function, Runtime="python3.13", Role=lambda_role_arn,
        Handler="subscribe.handler", Code={"ZipFile": _handler_zip()}, Tags={"sim2real": CHECK},
    ), "InvalidParameterValueException")["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=function),
                             "ResourceNotFoundException"))
    assert function_arn.endswith(f":function:{function}"), (
        f"CreateFunction returned ARN {function_arn!r}, not one ending in the function name"
    )

    source_role = ctx.unique_name("sim2real-subinv-dsrole-")
    iam.create_role(RoleName=source_role, AssumeRolePolicyDocument=_trusting("appsync.amazonaws.com"),
                    Tags=marker)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=source_role), "NoSuchEntity"))
    source_role_arn = iam.get_role(RoleName=source_role)["Role"]["Arn"]
    iam.put_role_policy(RoleName=source_role, PolicyName="invoke-subscribe-handler",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                            "Effect": "Allow", "Action": "lambda:InvokeFunction",
                            "Resource": function_arn}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=source_role, PolicyName="invoke-subscribe-handler"), "NoSuchEntity"))

    api = appsync.create_api(
        name=ctx.unique_name("sim2real-subinv-api-"),
        eventConfig={"authProviders": _KEY_AUTH, "connectionAuthModes": _KEY_AUTH,
                     "defaultPublishAuthModes": _KEY_AUTH, "defaultSubscribeAuthModes": _KEY_AUTH},
        tags={"sim2real": CHECK},
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))
    assert api_id.isalnum(), f"CreateApi returned apiId {api_id!r}, expected an alphanumeric id"

    source = ctx.unique_name("sim2real_subinv_src_").replace("-", "_")
    _until_role_usable(lambda: appsync.create_data_source(
        apiId=api_id, name=source, type="AWS_LAMBDA", serviceRoleArn=source_role_arn,
        lambdaConfig={"lambdaFunctionArn": function_arn},
    ), "BadRequestException")
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name=source),
                             "NotFoundException"))

    def on_subscribe(invoke_type: str) -> dict:
        return {"onSubscribe": {"behavior": "DIRECT", "integration": {
            "dataSourceName": source, "lambdaConfig": {"invokeType": invoke_type}}}}

    enum_refusal = (
        "1 validation error detected: Value at "
        "'handlerConfigs.onSubscribe.integration.lambdaConfig.invokeType' failed to satisfy "
        "constraint: Member must satisfy enum value set: [REQUEST_RESPONSE, EVENT]"
    )
    for outside in ("SYNCHRONOUS", "event"):
        bad_namespace = ctx.unique_name("sim2real-subinv-bad-")
        code, message = _refused(lambda: appsync.create_channel_namespace(
            apiId=api_id, name=bad_namespace, handlerConfigs=on_subscribe(outside)))
        ctx.on_cleanup(_teardown(lambda name=bad_namespace: appsync.delete_channel_namespace(
            apiId=api_id, name=name), "NotFoundException"))
        assert code == "ValidationException", f"invokeType {outside} was refused with {code!r}"
        assert message == enum_refusal, (
            f"invokeType {outside} was refused with message {message!r}"
        )
        lookup = _refused(lambda: appsync.get_channel_namespace(apiId=api_id, name=bad_namespace))
        assert lookup == ("NotFoundException", "Channel namespace not found."), (
            f"the namespace refused for invokeType {outside} read back as {lookup!r}"
        )

    stored_namespaces = []
    for legal in ("REQUEST_RESPONSE", "EVENT"):
        good_namespace = ctx.unique_name("sim2real-subinv-ok-")
        appsync.create_channel_namespace(apiId=api_id, name=good_namespace,
                                         handlerConfigs=on_subscribe(legal))
        ctx.on_cleanup(_teardown(lambda name=good_namespace: appsync.delete_channel_namespace(
            apiId=api_id, name=name), "NotFoundException"))
        stored_namespaces.append(good_namespace)
        stored = appsync.get_channel_namespace(
            apiId=api_id, name=good_namespace)["channelNamespace"]["handlerConfigs"]
        assert stored == on_subscribe(legal), (
            f"the {legal} namespace stored handlerConfigs {stored!r}"
        )

    listed: list[str] = []
    page_token = None
    while True:
        page = appsync.list_channel_namespaces(
            apiId=api_id, **({"nextToken": page_token} if page_token else {}))
        listed.extend(entry["name"] for entry in page["channelNamespaces"])
        page_token = page.get("nextToken")
        if not page_token:
            break
    assert sorted(listed) == sorted(stored_namespaces), (
        f"the API lists {len(listed)} namespaces; only the REQUEST_RESPONSE and EVENT ones "
        "were stored"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

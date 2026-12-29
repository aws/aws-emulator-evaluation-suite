"""http-api-aws-integration-type-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-aws-integration-type-rejected"
GROUP = "integrations"
SERVICES = ["apigatewayv2"]

_MARK = {"sim2real": "http-api-aws-integration-type"}

_FUNCTION_SOURCE = """
def handler(event, context):
    return {"statusCode": 200, "body": "ok"}
"""

_REFUSAL = (
    "Currently, an API with a protocol type of HTTP may only be associated with proxy "
    "integrations (AWS_PROXY, HTTP_PROXY)"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but it succeeded: {result!r}")


def _function(ctx) -> str:
    """A function of the check's own, behind a role with no permissions; returns its ARN."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    role_name = ctx.unique_name("sim2real-agw2-awsint-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _MARK["sim2real"]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _FUNCTION_SOURCE)
    name = ctx.unique_name("sim2real-agw2-awsint-fn-")[:64]
    attempt = 0
    while True:
        attempt += 1
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": buf.getvalue()},
                Tags=_MARK,
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is refused until it reaches Lambda; that is the only code retried.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt >= 10:
                raise
            time.sleep(min(2.0 * attempt, 10.0))
    ctx.on_cleanup(
        _teardown(lambda n=name: lam.delete_function(FunctionName=n), "ResourceNotFoundException")
    )
    return arn


def _integration_types(agw, api_id: str) -> list:
    items, token = [], None
    while True:
        page = agw.get_integrations(ApiId=api_id, **({"NextToken": token} if token else {}))
        items.extend(i.get("IntegrationType") for i in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return sorted(items)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """An HTTP API refuses the AWS integration type, on create and on update, and stores nothing,
    while the same Lambda invocation URI is taken as AWS_PROXY there and as AWS on a WebSocket API.
    Reference: https://docs.aws.amazon.com/apigatewayv2/latest/api-reference/apis-apiid-integrations.html
    """
    agw = ctx.client("apigatewayv2")
    fn_arn = _function(ctx)
    partition = fn_arn.split(":")[1]
    assert re.fullmatch(
        rf"arn:{partition}:lambda:{re.escape(ctx.region)}:{ctx.account}:function:sim2real-[\w-]+",
        fn_arn,
    ), f"CreateFunction answered an ARN of an unexpected form: {fn_arn!r}"
    invoke_uri = (
        f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
        f"{fn_arn}/invocations"
    )

    http_id = agw.create_api(
        Name=ctx.unique_name("sim2real-agw2-awsint-http-"), ProtocolType="HTTP", Tags=_MARK
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda a=http_id: agw.delete_api(ApiId=a), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", http_id), f"CreateApi(HTTP) answered ApiId {http_id!r}"
    ws_id = agw.create_api(
        Name=ctx.unique_name("sim2real-agw2-awsint-ws-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action",
        Tags=_MARK,
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda a=ws_id: agw.delete_api(ApiId=a), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", ws_id), f"CreateApi(WEBSOCKET) answered ApiId {ws_id!r}"
    assert ws_id != http_id, "two CreateApi calls answered the same ApiId"

    # The refusal: the AWS type on the HTTP API.
    got = _refusal(
        lambda: agw.create_integration(
            ApiId=http_id,
            IntegrationType="AWS",
            IntegrationMethod="POST",
            IntegrationUri=invoke_uri,
        )
    )
    assert got == ("BadRequestException", _REFUSAL), (
        f"CreateIntegration(AWS) on an HTTP API answered {got!r}"
    )
    assert _integration_types(agw, http_id) == [], (
        f"the refused create left integrations behind: {_integration_types(agw, http_id)!r}"
    )

    # The legal neighbour on the same HTTP API: the proxy type with the same function.
    proxy = agw.create_integration(
        ApiId=http_id,
        IntegrationType="AWS_PROXY",
        IntegrationUri=fn_arn,
        PayloadFormatVersion="2.0",
    )
    assert proxy.get("IntegrationType") == "AWS_PROXY", (
        f"CreateIntegration(AWS_PROXY) answered type {proxy.get('IntegrationType')!r}"
    )
    proxy_id = proxy["IntegrationId"]
    assert re.fullmatch(r"[a-z0-9]{7}", proxy_id), f"unexpected IntegrationId {proxy_id!r}"

    # Moving the stored integration to the AWS type is refused the same way and changes nothing.
    got = _refusal(
        lambda: agw.update_integration(
            ApiId=http_id,
            IntegrationId=proxy_id,
            IntegrationType="AWS",
            IntegrationMethod="POST",
            IntegrationUri=invoke_uri,
        )
    )
    assert got == ("BadRequestException", _REFUSAL), (
        f"UpdateIntegration to AWS on an HTTP API answered {got!r}"
    )
    kept = agw.get_integration(ApiId=http_id, IntegrationId=proxy_id)
    assert (kept.get("IntegrationType"), kept.get("IntegrationUri")) == ("AWS_PROXY", fn_arn), (
        "the refused update must leave the integration as it was; GetIntegration reads "
        f"{kept.get('IntegrationType')!r} / {kept.get('IntegrationUri')!r}"
    )
    assert _integration_types(agw, http_id) == ["AWS_PROXY"], (
        f"the HTTP API must hold exactly its proxy integration: {_integration_types(agw, http_id)!r}"
    )

    # The positive control: the identical AWS integration on a WebSocket API.
    ws_int = agw.create_integration(
        ApiId=ws_id,
        IntegrationType="AWS",
        IntegrationMethod="POST",
        IntegrationUri=invoke_uri,
    )
    ws_int_id = ws_int["IntegrationId"]
    assert re.fullmatch(r"[a-z0-9]{7}", ws_int_id), f"unexpected IntegrationId {ws_int_id!r}"
    read = agw.get_integration(ApiId=ws_id, IntegrationId=ws_int_id)
    assert (read.get("IntegrationType"), read.get("IntegrationUri")) == ("AWS", invoke_uri), (
        "a WebSocket API must store the AWS integration as sent; GetIntegration reads "
        f"{read.get('IntegrationType')!r} / {read.get('IntegrationUri')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

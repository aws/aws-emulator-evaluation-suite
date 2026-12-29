"""websocket-aws-proxy-integration-defaults-to-its-timeout-ceiling."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-aws-proxy-integration-defaults-to-its-timeout-ceiling"
GROUP = "integrations"
SERVICES = ["apigatewayv2"]

_WS_CEILING_MS = 29000
_HTTP_DEFAULT_MS = 30000


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes mean already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn()`` raises; a success fails the check with its result."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """An AWS_PROXY integration created with no TimeoutInMillis on a WEBSOCKET API reads back 29000,
    which is also the most an update may set, while the same integration on an HTTP API reads 30000.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/limits.html
    """
    agw = ctx.client("apigatewayv2")
    # The function is only named by the integration: no route is deployed, so nothing calls it.
    fn_arn = (
        f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:"
        f"{ctx.unique_name('sim2real-timeout-fn-')}"
    )

    ws_id = agw.create_api(
        Name=ctx.unique_name("sim2real-timeout-ws-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action",
        Tags={"sim2real": CHECK},
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda a=ws_id: agw.delete_api(ApiId=a), "NotFoundException"))
    ws_integ = agw.create_integration(
        ApiId=ws_id,
        IntegrationType="AWS_PROXY",
        IntegrationMethod="POST",
        IntegrationUri=(
            f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"
        ),
    )["IntegrationId"]
    read = agw.get_integration(ApiId=ws_id, IntegrationId=ws_integ)["TimeoutInMillis"]
    assert read == _WS_CEILING_MS, f"the WEBSOCKET integration's default timeout read {read!r}"

    got = _refusal(
        lambda: agw.update_integration(
            ApiId=ws_id, IntegrationId=ws_integ, TimeoutInMillis=_WS_CEILING_MS + 1
        )
    )
    expected = ("BadRequestException", f"Timeout should be between 50 ms and {_WS_CEILING_MS} ms")
    assert got == expected, f"a timeout one past the default was refused with {got!r}, not {expected!r}"
    kept = agw.get_integration(ApiId=ws_id, IntegrationId=ws_integ)["TimeoutInMillis"]
    assert kept == _WS_CEILING_MS, f"the refused update left the timeout at {kept!r}"

    agw.update_integration(ApiId=ws_id, IntegrationId=ws_integ, TimeoutInMillis=50)
    lowered = agw.get_integration(ApiId=ws_id, IntegrationId=ws_integ)["TimeoutInMillis"]
    assert lowered == 50, f"an update to the 50 ms floor read back {lowered!r}"

    agw.update_integration(ApiId=ws_id, IntegrationId=ws_integ, TimeoutInMillis=_WS_CEILING_MS)
    raised = agw.get_integration(ApiId=ws_id, IntegrationId=ws_integ)["TimeoutInMillis"]
    assert raised == _WS_CEILING_MS, (
        f"an update to the {_WS_CEILING_MS} ms ceiling read back {raised!r}"
    )

    http_id = agw.create_api(
        Name=ctx.unique_name("sim2real-timeout-http-"), ProtocolType="HTTP", Tags={"sim2real": CHECK}
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda a=http_id: agw.delete_api(ApiId=a), "NotFoundException"))
    http_integ = agw.create_integration(
        ApiId=http_id, IntegrationType="AWS_PROXY", IntegrationUri=fn_arn, PayloadFormatVersion="2.0"
    )["IntegrationId"]
    http_read = agw.get_integration(ApiId=http_id, IntegrationId=http_integ)["TimeoutInMillis"]
    assert http_read == _HTTP_DEFAULT_MS, f"the HTTP integration's default timeout read {http_read!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

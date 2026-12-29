"""http-api-update-integration-content-handling-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-update-integration-content-handling-rejected"
GROUP = "integration-validation"
SERVICES = ["apigatewayv2"]

# Id forms: an API id and an integration id.
_API_ID = r"[a-z0-9]{10}"
_INTEGRATION_ID = r"[a-z0-9]{7}"
_REFUSAL = (
    "BadRequestException",
    "Currently, a ContentHandlingStrategy is not supported for APIs with a protocol type of HTTP",
)


def _shape(value) -> str:
    """The length and character classes of ``value``, so a message never carries the id itself."""
    if not isinstance(value, str):
        return f"a {type(value).__name__}"
    classes = {"a-z" if c.islower() else "A-Z" if c.isupper() else "0-9" if c.isdigit() else c
               for c in value}
    return f"{len(value)} chars of {sorted(classes)}"


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` once it matches ``pattern`` in full; a mismatch fails naming only its shape."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} does not match {pattern}: it is {_shape(value)}"
    )
    return value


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the update was accepted: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateIntegration on an HTTP API refuses a ContentHandlingStrategy with BadRequestException,
    applying nothing else the request carried; the same field updates a WebSocket integration.
    """
    agw = ctx.client("apigatewayv2")
    http = agw.create_api(
        Name=ctx.unique_name("sim2real-chs-http-"), ProtocolType="HTTP",
        Tags={"sim2real": CHECK},
    )
    http_id = _shaped(http["ApiId"], _API_ID, "the HTTP API id")
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=http_id), "NotFoundException"))
    # The API's own published address as the backend; the API has no stage, so nothing calls it.
    integ = agw.create_integration(
        ApiId=http_id, IntegrationType="HTTP_PROXY", IntegrationMethod="GET",
        IntegrationUri=f"{http['ApiEndpoint']}/origin", PayloadFormatVersion="1.0",
    )
    integ_id = _shaped(integ["IntegrationId"], _INTEGRATION_ID, "the HTTP integration id")
    base_timeout = integ["TimeoutInMillis"]
    assert base_timeout != 12000, f"the new integration already holds timeout {base_timeout!r}"

    got = _refusal(lambda: agw.update_integration(
        ApiId=http_id, IntegrationId=integ_id,
        ContentHandlingStrategy="CONVERT_TO_TEXT", TimeoutInMillis=12000,
    ))
    assert got == _REFUSAL, f"the HTTP API update answered {got!r}, expected {_REFUSAL!r}"

    unchanged = agw.get_integration(ApiId=http_id, IntegrationId=integ_id)
    assert "ContentHandlingStrategy" not in unchanged, (
        f"the refused strategy was stored: {unchanged.get('ContentHandlingStrategy')!r}"
    )
    assert unchanged["TimeoutInMillis"] == base_timeout, (
        f"the refused update still set the timeout to {unchanged['TimeoutInMillis']!r}"
    )

    # The legal neighbour: the same update without the strategy applies.
    agw.update_integration(ApiId=http_id, IntegrationId=integ_id, TimeoutInMillis=12000)
    applied = agw.get_integration(ApiId=http_id, IntegrationId=integ_id)
    assert applied["TimeoutInMillis"] == 12000, (
        f"the update without a strategy left the timeout at {applied['TimeoutInMillis']!r}"
    )

    ws = agw.create_api(
        Name=ctx.unique_name("sim2real-chs-ws-"), ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action", Tags={"sim2real": CHECK},
    )
    ws_id = _shaped(ws["ApiId"], _API_ID, "the WebSocket API id")
    assert ws_id != http_id, "the two APIs got one id"
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=ws_id), "NotFoundException"))
    mock_id = _shaped(agw.create_integration(
        ApiId=ws_id, IntegrationType="MOCK",
        RequestTemplates={"$default": '{"statusCode": 200}'},
        TemplateSelectionExpression="\\$default",
    )["IntegrationId"], _INTEGRATION_ID, "the WebSocket integration id")
    agw.update_integration(
        ApiId=ws_id, IntegrationId=mock_id, ContentHandlingStrategy="CONVERT_TO_TEXT"
    )
    stored = agw.get_integration(ApiId=ws_id, IntegrationId=mock_id)
    assert stored.get("ContentHandlingStrategy") == "CONVERT_TO_TEXT", (
        f"the WebSocket integration reads back strategy {stored.get('ContentHandlingStrategy')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

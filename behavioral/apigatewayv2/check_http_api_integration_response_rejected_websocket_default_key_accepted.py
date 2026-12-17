"""http-api-integration-response-rejected-websocket-default-key-accepted."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-integration-response-rejected-websocket-default-key-accepted"
GROUP = "integration-response"
SERVICES = ["apigatewayv2"]

_LABEL = {"sim2real": "integration-response-protocol"}


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    got.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _response_keys(agw, api_id: str, integ_id: str) -> list[str]:
    keys, token = [], None
    while True:
        page = agw.get_integration_responses(
            ApiId=api_id, IntegrationId=integ_id, **({"NextToken": token} if token else {})
        )
        keys.extend(r["IntegrationResponseKey"] for r in page["Items"])
        token = page.get("NextToken")
        if not token:
            return sorted(keys)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """CreateIntegrationResponse with key $default is refused on an HTTP API's proxy integration and
    stores nothing, while a WebSocket MOCK integration accepts the same $default key.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-api-integration-responses.html
    """
    agw = ctx.client("apigatewayv2")
    http_api = agw.create_api(
        Name=ctx.unique_name("sim2real-irp-http-"), ProtocolType="HTTP", Tags=_LABEL
    )
    http_id = http_api["ApiId"]
    ctx.on_cleanup(lambda: agw.delete_api(ApiId=http_id))
    ws_id = agw.create_api(
        Name=ctx.unique_name("sim2real-irp-ws-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.step",
        Tags=_LABEL,
    )["ApiId"]
    ctx.on_cleanup(lambda: agw.delete_api(ApiId=ws_id))

    # The proxy target is the API's own published endpoint; nothing is invoked.
    http_integ = agw.create_integration(
        ApiId=http_id,
        IntegrationType="HTTP_PROXY",
        IntegrationMethod="GET",
        IntegrationUri=http_api["ApiEndpoint"],
        PayloadFormatVersion="1.0",
    )["IntegrationId"]

    got = _refusal(lambda: agw.create_integration_response(
        ApiId=http_id, IntegrationId=http_integ, IntegrationResponseKey="$default"
    ))
    assert got == (
        "BadRequestException",
        "IntegrationResponses are currently not supported for this API protocol type. "
        "This is because the API may only be configured with proxy integration at this time.",
    ), f"CreateIntegrationResponse on an HTTP API answered {got!r}"
    stored = _response_keys(agw, http_id, http_integ)
    assert stored == [], f"the refused create left integration responses {stored!r}"
    read = agw.get_integration(ApiId=http_id, IntegrationId=http_integ)
    assert read["IntegrationType"] == "HTTP_PROXY", (
        f"the refused create changed the integration type to {read['IntegrationType']!r}"
    )

    ws_integ = agw.create_integration(
        ApiId=ws_id,
        IntegrationType="MOCK",
        RequestTemplates={"$default": '{"statusCode": 200}'},
        TemplateSelectionExpression="\\$default",
    )["IntegrationId"]
    made = agw.create_integration_response(
        ApiId=ws_id, IntegrationId=ws_integ, IntegrationResponseKey="$default"
    )
    assert made["IntegrationResponseKey"] == "$default", (
        f"the WebSocket integration response was stored under {made['IntegrationResponseKey']!r}"
    )
    fetched = agw.get_integration_response(
        ApiId=ws_id, IntegrationId=ws_integ, IntegrationResponseId=made["IntegrationResponseId"]
    )
    assert fetched["IntegrationResponseKey"] == "$default", (
        f"GetIntegrationResponse reads key {fetched['IntegrationResponseKey']!r}"
    )
    listed = _response_keys(agw, ws_id, ws_integ)
    assert listed == ["$default"], f"the WebSocket integration lists responses {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""websocket-integration-response-header-parameter-rejected-template-update-served."""
from __future__ import annotations

import json
import ssl
import time

import websocket
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-integration-response-header-parameter-rejected-template-update-served"
GROUP = "integration-response"
SERVICES = ["apigatewayv2"]

_STAGE = "edge"
_LABEL = {"sim2real": "ws-response-parameters"}
_HEADER_KEY = "method.response.header.X-Trace"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    got.pop("ResponseMetadata", None)
    raise AssertionError(f"the update was expected to be refused but succeeded: {got!r}")


def _publish(agw, api_id: str, stage_exists: bool) -> None:
    """Deploy the API's current configuration to the stage, waiting until it is DEPLOYED."""
    dep_id = agw.create_deployment(ApiId=api_id)["DeploymentId"]
    deadline = time.monotonic() + 90
    while True:
        status = agw.get_deployment(ApiId=api_id, DeploymentId=dep_id)["DeploymentStatus"]
        if status == "DEPLOYED":
            break
        assert status != "FAILED", f"deployment ended {status!r}"
        assert time.monotonic() < deadline, f"deployment still {status!r} after 90 s"
        time.sleep(2)
    if stage_exists:
        agw.update_stage(ApiId=api_id, StageName=_STAGE, DeploymentId=dep_id)
    else:
        agw.create_stage(ApiId=api_id, StageName=_STAGE, DeploymentId=dep_id)


def _ssl_options(ctx) -> dict:
    verify = ctx.http_verify
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _reply(ctx, url: str) -> dict:
    """One frame sent, one reply read and parsed, the connection closed."""
    last = None
    for attempt in range(10):
        try:
            conn = websocket.create_connection(url, timeout=15, sslopt=_ssl_options(ctx))
            break
        except (websocket.WebSocketException, OSError) as exc:
            last = exc
            time.sleep(min(2 * (attempt + 1), 8))
    else:
        raise AssertionError(f"the stage never accepted a WebSocket connection: {last!r}")
    try:
        conn.send(json.dumps({"op": "status"}))
        return json.loads(conn.recv())
    finally:
        conn.close()


def _served(ctx, url: str, want: dict) -> dict:
    """Poll the stage until a reply equals ``want``; a stage switch reaches clients gradually."""
    deadline = time.monotonic() + 60
    while True:
        got = _reply(ctx, url)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c6",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A WebSocket MOCK integration response refuses a method.response.header mapping and stores
    nothing, while a template update on the same response is accepted and served to clients.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-api-integration-responses.html
    """
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(
        Name=ctx.unique_name("sim2real-wsirp-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.op",
        Tags=_LABEL,
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(lambda: agw.delete_api(ApiId=api_id))

    integ_id = agw.create_integration(
        ApiId=api_id,
        IntegrationType="MOCK",
        RequestTemplates={"$default": '{"statusCode": 200}'},
        TemplateSelectionExpression="\\$default",
    )["IntegrationId"]
    resp_id = agw.create_integration_response(
        ApiId=api_id,
        IntegrationId=integ_id,
        IntegrationResponseKey="$default",
        TemplateSelectionExpression="\\$default",
        ResponseTemplates={"$default": '{"state": "first"}'},
    )["IntegrationResponseId"]
    route_id = agw.create_route(
        ApiId=api_id,
        RouteKey="status",
        Target=f"integrations/{integ_id}",
        RouteResponseSelectionExpression="$default",
    )["RouteId"]
    agw.create_route_response(ApiId=api_id, RouteId=route_id, RouteResponseKey="$default")
    _publish(agw, api_id, stage_exists=False)
    url = ctx.stage_url(api["ApiEndpoint"], _STAGE)

    first = _reply(ctx, url)
    assert first == {"state": "first"}, f"the stage first answered {first!r}"

    got = _refusal(lambda: agw.update_integration_response(
        ApiId=api_id,
        IntegrationId=integ_id,
        IntegrationResponseId=resp_id,
        ResponseParameters={_HEADER_KEY: "'abc'"},
    ))
    expected = (
        "BadRequestException",
        "Invalid mapping expression specified: Validation Result: warnings : [], "
        f"errors : [Invalid mapping expression specified: {_HEADER_KEY}]",
    )
    assert got == expected, f"the header mapping update answered {got!r}, expected {expected!r}"

    stored = agw.get_integration_response(
        ApiId=api_id, IntegrationId=integ_id, IntegrationResponseId=resp_id
    )
    assert "ResponseParameters" not in stored or stored["ResponseParameters"] == {}, (
        f"the refused update stored parameters {stored.get('ResponseParameters')!r}"
    )
    assert stored["ResponseTemplates"] == {"$default": '{"state": "first"}'}, (
        f"the refused update changed the templates to {stored['ResponseTemplates']!r}"
    )

    updated = agw.update_integration_response(
        ApiId=api_id,
        IntegrationId=integ_id,
        IntegrationResponseId=resp_id,
        ResponseTemplates={"$default": '{"state": "second"}'},
    )
    assert updated["ResponseTemplates"] == {"$default": '{"state": "second"}'}, (
        f"the template update returned templates {updated['ResponseTemplates']!r}"
    )
    _publish(agw, api_id, stage_exists=True)

    second = _served(ctx, url, {"state": "second"})
    assert second == {"state": "second"}, (
        f"after the template update was deployed the stage answered {second!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

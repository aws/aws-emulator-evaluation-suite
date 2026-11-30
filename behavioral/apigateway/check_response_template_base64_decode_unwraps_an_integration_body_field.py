"""response-template-base64-decode-unwraps-an-integration-body-field."""
from __future__ import annotations

import base64
import json
import secrets
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-base64-decode-unwraps-an-integration-body-field"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

STAGE = "live"


def _throttle_safe(fn):
    """Run ``fn``, waiting out the control plane's per-account rate limit, at most 8 attempts."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(8.0, 1.0 * 2**attempt))


def _drop_api(apigw, api_id):
    """Delete the REST API; an API already gone is the only accepted failure."""

    def undo() -> None:
        try:
            _throttle_safe(lambda: apigw.delete_rest_api(restApiId=api_id))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _tls(ctx) -> ssl.SSLContext:
    """Verify the target's certificate, against ctx.http_verify's CA bundle when it names one."""
    verify = ctx.http_verify
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _call(ctx, url):
    """GET ``url``; ``(status, body text)`` for success and HTTP error answers alike."""
    try:
        with urllib.request.urlopen(urllib.request.Request(url), timeout=20, context=_tls(ctx)) as resp:  # noqa: S310
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8")


def _get_method(apigw, api_id, resource_id):
    _throttle_safe(lambda: apigw.put_method(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", authorizationType="NONE"))
    _throttle_safe(lambda: apigw.put_method_response(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode="200"))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A response template's $util.base64Decode turns a base64 field of the integration's body
    into the original text in the client's response, while $input.path leaves the field encoded.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    apigw = ctx.client("apigateway")
    api_id = _throttle_safe(lambda: apigw.create_rest_api(
        name=ctx.unique_name("sim2real-b64resp-"),
        description="sim2real response-template base64 decode",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_drop_api(apigw, api_id))

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    origin = _throttle_safe(lambda: apigw.create_resource(
        restApiId=api_id, parentId=root, pathPart="origin"))["id"]
    edge = _throttle_safe(lambda: apigw.create_resource(
        restApiId=api_id, parentId=root, pathPart="edge"))["id"]

    # The decoded text is itself a JSON object, so the client can parse what the decode produced.
    marker = secrets.token_hex(8)
    plain = json.dumps({"marker": marker, "count": 7}, separators=(",", ":"))
    encoded = base64.b64encode(plain.encode("utf-8")).decode("ascii")

    _get_method(apigw, api_id, origin)
    _throttle_safe(lambda: apigw.put_integration(
        restApiId=api_id, resourceId=origin, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'}))
    _throttle_safe(lambda: apigw.put_integration_response(
        restApiId=api_id, resourceId=origin, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": json.dumps({"payload": encoded})}))

    base = ctx.api_url(api_id, STAGE).rstrip("/")
    _get_method(apigw, api_id, edge)
    _throttle_safe(lambda: apigw.put_integration(
        restApiId=api_id, resourceId=edge, httpMethod="GET", type="HTTP",
        integrationHttpMethod="GET", uri=f"{base}/origin"))
    _throttle_safe(lambda: apigw.put_integration_response(
        restApiId=api_id, resourceId=edge, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": (
            "#set($p = $input.path('$.payload'))\n"
            '{"decoded": $util.base64Decode($p), "kept": "$p"}'
        )}))

    deployment = _throttle_safe(lambda: apigw.create_deployment(restApiId=api_id))["id"]
    _throttle_safe(lambda: apigw.create_stage(
        restApiId=api_id, stageName=STAGE, deploymentId=deployment, tags={"sim2real": CHECK}))

    # A new stage starts serving shortly after CreateStage returns; poll until it answers 200.
    deadline = time.monotonic() + 120
    while True:
        status, text = _call(ctx, f"{base}/edge")
        if status == 200 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == 200, f"GET /edge never answered 200; last answer {status!r}: {text[:300]!r}"

    body = json.loads(text)
    assert body.get("decoded") == {"marker": marker, "count": 7}, (
        f"expected the decoded integration field {plain!r} as a JSON object, got {body!r}"
    )
    assert body.get("kept") == encoded, (
        f"expected $input.path to leave the field base64 {encoded!r}, got {body.get('kept')!r}"
    )

    # The integration itself still serves the encoded form: the decode happened at the edge.
    o_status, o_text = _call(ctx, f"{base}/origin")
    assert (o_status, json.loads(o_text)) == (200, {"payload": encoded}), (
        f"expected the origin to answer 200 with the encoded payload, got {o_status!r}: {o_text!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

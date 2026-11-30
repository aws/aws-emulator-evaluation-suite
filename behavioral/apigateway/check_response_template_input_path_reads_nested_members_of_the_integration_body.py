"""response-template-input-path-reads-nested-members-of-the-integration-body."""
from __future__ import annotations

import json
import secrets
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-input-path-reads-nested-members-of-the-integration-body"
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
    """A response template's $input.path resolves a nested member, a list index and a whole list of
    the integration's body, and $input.json of the same path yields the member as a JSON string.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    apigw = ctx.client("apigateway")
    api_id = _throttle_safe(lambda: apigw.create_rest_api(
        name=ctx.unique_name("sim2real-inpath-"),
        description="sim2real response-template input path",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_drop_api(apigw, api_id))

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    origin = _throttle_safe(lambda: apigw.create_resource(
        restApiId=api_id, parentId=root, pathPart="origin"))["id"]
    edge = _throttle_safe(lambda: apigw.create_resource(
        restApiId=api_id, parentId=root, pathPart="edge"))["id"]

    order_id = secrets.token_hex(6)
    middle_sku = "sku-" + secrets.token_hex(4)
    lines = [{"sku": "sku-first", "qty": 2}, {"sku": middle_sku, "qty": 5},
             {"sku": "sku-last", "qty": 4}]
    upstream = {"order": {"id": order_id, "lines": lines}}

    _get_method(apigw, api_id, origin)
    _throttle_safe(lambda: apigw.put_integration(
        restApiId=api_id, resourceId=origin, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'}))
    _throttle_safe(lambda: apigw.put_integration_response(
        restApiId=api_id, resourceId=origin, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": json.dumps(upstream)}))

    base = ctx.api_url(api_id, STAGE).rstrip("/")
    _get_method(apigw, api_id, edge)
    _throttle_safe(lambda: apigw.put_integration(
        restApiId=api_id, resourceId=edge, httpMethod="GET", type="HTTP",
        integrationHttpMethod="GET", uri=f"{base}/origin"))
    _throttle_safe(lambda: apigw.put_integration_response(
        restApiId=api_id, resourceId=edge, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": (
            "#set($all = $input.path('$.order.lines'))\n"
            "#set($total = 0)\n"
            "#foreach($line in $all)#set($total = $total + $line.qty)#end\n"
            '{"id": "$input.path(\'$.order.id\')",'
            ' "second": "$input.path(\'$.order.lines[1].sku\')",'
            " \"secondQty\": $input.path('$.order.lines[1].qty'),"
            ' "lineCount": $all.size(),'
            ' "totalQty": $total,'
            " \"secondJson\": $input.json('$.order.lines[1]')}"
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
    expected = {
        "id": order_id,
        "second": middle_sku,
        "secondQty": 5,
        "lineCount": 3,
        "totalQty": sum(line["qty"] for line in lines),
        "secondJson": lines[1],
    }
    assert body == expected, f"expected the mapped body {expected!r}, got {body!r}"

    # The integration itself still serves the unmapped document: the selection happened at the edge.
    o_status, o_text = _call(ctx, f"{base}/origin")
    assert (o_status, json.loads(o_text)) == (200, upstream), (
        f"expected the origin to answer 200 with {upstream!r}, got {o_status!r}: {o_text!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

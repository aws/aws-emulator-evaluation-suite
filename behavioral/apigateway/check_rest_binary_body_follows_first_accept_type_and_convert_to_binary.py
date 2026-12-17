"""rest-binary-body-follows-first-accept-type-and-convert-to-binary."""
from __future__ import annotations

import base64
import hashlib
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-binary-body-follows-first-accept-type-and-convert-to-binary"
GROUP = "binary-media"
SERVICES = ["apigateway"]

PNG = "image/png"
JSON = "application/json"


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A stage decodes a base64 text integration body only when the FIRST Accept type is binary,
    and an integration response set to CONVERT_TO_BINARY decodes it under a text Accept too.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-payload-encodings-workflow.html
    """
    apigw = ctx.client("apigateway")
    name = ctx.unique_name("sim2real-binfirst")
    # Bytes that are not valid UTF-8 and change with every run's name.
    payload = b"\xff\xfe" + hashlib.sha256(name.encode()).digest()
    encoded = base64.b64encode(payload).decode()

    api_id = apigw.create_rest_api(
        name=name, description="sim2real binary accept order", binaryMediaTypes=[PNG],
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _delete_api(ctx, apigw, a))

    listed = apigw.get_rest_api(restApiId=api_id).get("binaryMediaTypes")
    assert listed == [PNG], f"GetRestApi binaryMediaTypes must read [{PNG!r}], got {listed!r}"

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    stage = "v1"
    base = ctx.rest_api_url(api_id, stage)
    _mock_source(apigw, api_id, root, encoded)
    _http_get(apigw, api_id, root, "plain", f"{base}/src", None)
    forced_id = _http_get(apigw, api_id, root, "forced", f"{base}/src", "CONVERT_TO_BINARY")
    handling = apigw.get_integration_response(
        restApiId=api_id, resourceId=forced_id, httpMethod="GET", statusCode="200",
    ).get("contentHandling")
    assert handling == "CONVERT_TO_BINARY", (
        f"GetIntegrationResponse contentHandling must read 'CONVERT_TO_BINARY', got {handling!r}"
    )
    apigw.create_deployment(restApiId=api_id, stageName=stage)

    status, body = _await_200(ctx, f"{base}/src", JSON)
    assert (status, body) == (200, encoded.encode()), (
        f"the source must serve the base64 text {encoded!r}, got ({status!r}, {body!r})"
    )

    status, body = _await_200(ctx, f"{base}/plain", PNG)
    assert (status, body) == (200, payload), (
        f"Accept {PNG!r} must return the decoded bytes {payload!r}, got ({status!r}, {body!r})"
    )

    status, body = _get(ctx, f"{base}/plain", f"{JSON}, {PNG}")
    assert (status, body) == (200, encoded.encode()), (
        f"Accept '{JSON}, {PNG}' names a text type first, so the base64 text {encoded!r} must "
        f"come back undecoded; got ({status!r}, {body!r})"
    )

    status, body = _get(ctx, f"{base}/plain", f"{PNG}, {JSON}")
    assert (status, body) == (200, payload), (
        f"Accept '{PNG}, {JSON}' names the binary type first, so the decoded bytes {payload!r} "
        f"must come back; got ({status!r}, {body!r})"
    )

    status, body = _get(ctx, f"{base}/forced", JSON)
    assert (status, body) == (200, payload), (
        f"CONVERT_TO_BINARY under Accept {JSON!r} must return the decoded bytes {payload!r}, "
        f"got ({status!r}, {body!r})"
    )


def _mock_source(apigw, api_id, parent, encoded):
    """GET /src: a MOCK integration whose response template writes the base64 text."""
    rid = apigw.create_resource(restApiId=api_id, parentId=parent, pathPart="src")["id"]
    apigw.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(
        restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
        requestTemplates={JSON: '{"statusCode": 200}'},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200",
        responseTemplates={JSON: encoded},
    )


def _http_get(apigw, api_id, parent, part, source, handling):
    """GET /<part>: an HTTP integration reading ``source``, its text response passed on untemplated."""
    rid = apigw.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    apigw.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(
        restApiId=api_id, resourceId=rid, httpMethod="GET", type="HTTP",
        integrationHttpMethod="GET", uri=source,
    )
    apigw.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    extra = {"contentHandling": handling} if handling else {}
    apigw.put_integration_response(
        restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200", **extra,
    )
    return rid


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()  # noqa: S323 - the target's own trust choice
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _get(ctx, url, accept):
    """(status, raw body) of a GET carrying one Accept header value."""
    req = urllib.request.Request(url, method="GET", headers={"Accept": accept})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def _await_200(ctx, url, accept):
    """GET until the new deployment answers 200; a fresh stage becomes servable asynchronously."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(120.0, (left - 60.0) if left else 120.0)
    while True:
        status, body = _get(ctx, url, accept)
        if status == 200 or time.monotonic() > deadline:
            return status, body
        time.sleep(2)


def _delete_api(ctx, apigw, api_id):
    """DeleteRestApi; a 429 (the delete is rate limited) backs off, at most 8 attempts."""
    wait = 2.0
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            left = ctx.time_left()
            if code != "TooManyRequestsException" or attempt == 7 or (left and left < wait + 5):
                raise
        time.sleep(wait)
        wait = min(wait * 2, 30.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

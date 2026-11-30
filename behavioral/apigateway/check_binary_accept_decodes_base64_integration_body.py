"""binary-accept-decodes-base64-integration-body."""
from __future__ import annotations

import base64
import hashlib
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "binary-accept-decodes-base64-integration-body"
GROUP = "binary-media"
SERVICES = ["apigateway"]

BINARY_TYPE = "application/octet-stream"
TEXT_TYPE = "application/json"


def _teardown(undo, *not_found):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_api(apigw, api_id):
    """DeleteRestApi is rate limited per account: a 429 backs off and retries, at most 8 times."""
    wait = 2.0
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 30.0)


def _ssl_context(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()  # noqa: S323 - the target's own trust choice
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _fetch(ctx, url, accept):
    """(status, raw body bytes) of a GET sent with one Accept media type."""
    req = urllib.request.Request(url, method="GET", headers={"Accept": accept})
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(ctx)) as resp:  # noqa: S310
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _served(ctx, url, accept):
    """Poll a fresh stage until it answers 200; the deployment propagates asynchronously."""
    deadline = time.monotonic() + 120
    while True:
        status, raw = _fetch(ctx, url, accept)
        if status == 200:
            return raw
        if time.monotonic() > deadline:
            raise AssertionError(f"GET {url} never answered 200; last {(status, raw[:200])!r}")
        time.sleep(2)


def _child(ctx, apigw, api_id, root, part):
    rid = apigw.create_resource(restApiId=api_id, parentId=root, pathPart=part)["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_resource(restApiId=api_id, resourceId=rid),
                             "NotFoundException"))
    return rid


def _relay(apigw, api_id, rid, source_url, handling=None):
    """A GET whose HTTP integration fetches ``source_url`` and passes its body on untemplated."""
    apigw.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=rid, httpMethod="GET", type="HTTP",
                          integrationHttpMethod="GET", uri=source_url)
    apigw.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    extra = {"contentHandling": handling} if handling else {}
    apigw.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="GET",
                                   statusCode="200", selectionPattern="", **extra)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A base64 text integration response is decoded to raw bytes for an Accept naming one of the
    API's binary media types, passed on as text for a text Accept, and decoded for a text Accept
    once the integration response sets CONVERT_TO_BINARY.
    """
    apigw = ctx.client("apigateway")
    name = ctx.unique_name("sim2real-binary-media-")
    # Bytes derived from the run's own name, with non-UTF-8 octets so a text pass-through cannot match.
    payload = hashlib.sha256(name.encode()).digest() + b"\x00\xff\x80\xfe"
    encoded = base64.b64encode(payload).decode()

    api_id = apigw.create_rest_api(
        name=name, description="sim2real binary media", binaryMediaTypes=[BINARY_TYPE],
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    api = apigw.get_rest_api(restApiId=api_id)
    assert api.get("binaryMediaTypes") == [BINARY_TYPE], (
        f"GetRestApi must read back binaryMediaTypes [{BINARY_TYPE!r}], got "
        f"{api.get('binaryMediaTypes')!r}"
    )
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    stage = "media"
    base = ctx.rest_api_url(api_id, stage)

    # The source: a MOCK whose response template is the payload's base64 text.
    src = _child(ctx, apigw, api_id, root, "src")
    apigw.put_method(restApiId=api_id, resourceId=src, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=src, httpMethod="GET", type="MOCK",
                          requestTemplates={TEXT_TYPE: '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=src, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=src, httpMethod="GET",
                                   statusCode="200", selectionPattern="",
                                   responseTemplates={TEXT_TYPE: encoded})
    _relay(apigw, api_id, _child(ctx, apigw, api_id, root, "blob"), f"{base}/src")
    _relay(apigw, api_id, _child(ctx, apigw, api_id, root, "tobin"), f"{base}/src",
           handling="CONVERT_TO_BINARY")

    apigw.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_teardown(lambda: apigw.delete_stage(restApiId=api_id, stageName=stage),
                             "NotFoundException"))

    source = _served(ctx, f"{base}/src", TEXT_TYPE)
    assert source == encoded.encode(), f"the source must serve {encoded!r}, got {source!r}"

    raw = _served(ctx, f"{base}/blob", BINARY_TYPE)
    assert raw == payload, (
        f"a binary Accept must receive the base64-decoded bytes {payload.hex()!r}, got {raw.hex()!r}"
    )

    status, raw = _fetch(ctx, f"{base}/blob", TEXT_TYPE)
    assert (status, raw) == (200, encoded.encode()), (
        f"a text Accept must receive the base64 text {encoded!r}, got {(status, raw)!r}"
    )

    status, raw = _fetch(ctx, f"{base}/tobin", TEXT_TYPE)
    assert (status, raw) == (200, payload), (
        f"CONVERT_TO_BINARY must decode to {payload.hex()!r} for a text Accept, got "
        f"{(status, raw.hex())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

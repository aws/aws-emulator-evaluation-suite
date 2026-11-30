"""request-template-base64-decoded-pass-header-mismatch-rejected-with-403."""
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

CHECK = "request-template-base64-decoded-pass-header-mismatch-rejected-with-403"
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


def _call(ctx, url, token):
    """POST to ``url`` with ``token`` in X-Pass; ``(status, body text)`` for every HTTP answer."""
    req = urllib.request.Request(
        url, data=b"{}", method="POST",
        headers={"Content-Type": "application/json", "X-Pass": token})
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx)) as resp:  # noqa: S310
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8")


REFUSAL = '{"message": "pass token refused"}'


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A MOCK request template that $util.base64Decode-s a header admits only the base64 of the
    expected token: a different token, or the right token sent unencoded, is refused with 403.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    apigw = ctx.client("apigateway")
    api_id = _throttle_safe(lambda: apigw.create_rest_api(
        name=ctx.unique_name("sim2real-b64req-"),
        description="sim2real request-template base64 decode",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_drop_api(apigw, api_id))

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    gate = _throttle_safe(lambda: apigw.create_resource(
        restApiId=api_id, parentId=root, pathPart="gate"))["id"]

    secret = secrets.token_hex(9)
    _throttle_safe(lambda: apigw.put_method(
        restApiId=api_id, resourceId=gate, httpMethod="POST", authorizationType="NONE"))
    _throttle_safe(lambda: apigw.put_integration(
        restApiId=api_id, resourceId=gate, httpMethod="POST", type="MOCK",
        requestTemplates={"application/json": (
            "#set($seen = $util.base64Decode($input.params('X-Pass')))\n"
            f'#if($seen == "{secret}")\n'
            '{"statusCode": 200}\n'
            "#else\n"
            '{"statusCode": 403}\n'
            "#end"
        )}))
    for code, pattern, template in (("200", None, '{"admitted": true}'),
                                    ("403", "403", REFUSAL)):
        _throttle_safe(lambda c=code: apigw.put_method_response(
            restApiId=api_id, resourceId=gate, httpMethod="POST", statusCode=c))
        extra = {"selectionPattern": pattern} if pattern else {}
        _throttle_safe(lambda c=code, t=template, e=extra: apigw.put_integration_response(
            restApiId=api_id, resourceId=gate, httpMethod="POST", statusCode=c,
            responseTemplates={"application/json": t}, **e))

    deployment = _throttle_safe(lambda: apigw.create_deployment(restApiId=api_id))["id"]
    _throttle_safe(lambda: apigw.create_stage(
        restApiId=api_id, stageName=STAGE, deploymentId=deployment, tags={"sim2real": CHECK}))
    url = ctx.api_url(api_id, STAGE).rstrip("/") + "/gate"

    def encode(text: str) -> str:
        return base64.b64encode(text.encode("ascii")).decode("ascii")

    # A new stage starts serving shortly after CreateStage returns; poll the admitted call to 200.
    deadline = time.monotonic() + 120
    while True:
        status, text = _call(ctx, url, encode(secret))
        if status == 200 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert (status, json.loads(text)) == (200, {"admitted": True}), (
        f"expected the base64 of the expected token to be admitted, got {status!r}: {text[:300]!r}"
    )

    other_secret = secrets.token_hex(9)
    while other_secret == secret:
        other_secret = secrets.token_hex(9)
    other = _call(ctx, url, encode(other_secret))
    assert other == (403, REFUSAL), (
        f"expected a different decoded token to be refused with 403 {REFUSAL!r}, got {other!r}"
    )

    # The plain token decodes to other bytes, so only a gateway that decodes refuses it.
    unencoded = _call(ctx, url, secret)
    assert unencoded == (403, REFUSAL), (
        f"expected the unencoded token to be refused with 403 {REFUSAL!r}, got {unencoded!r}"
    )

    again = _call(ctx, url, encode(secret))
    assert again[0] == 200 and json.loads(again[1]) == {"admitted": True}, (
        f"expected the encoded token to be admitted again after the refusals, got {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""mock-response-template-base64-decode-accepts-url-safe-unpadded-and-noisy-input."""
from __future__ import annotations

import base64
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mock-response-template-base64-decode-accepts-url-safe-unpadded-and-noisy-input"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

STAGE_NAME = "dec"
# UTF-8 text whose standard base64 holds '+', '/' and one '=' of padding.
PLAIN = "Grüße ~?> ~>?é"


def _rate_limited(call):
    """Run ``call``, backing off on the control plane's TooManyRequests, at most 8 tries."""
    pause = 1.5
    for remaining in range(7, -1, -1):
        try:
            return call()
        except ClientError as err:
            if err.response["Error"]["Code"] != "TooManyRequestsException" or remaining == 0:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 10.0)
    raise AssertionError("unreachable")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get_blob(ctx, url, blob):
    """GET ``url`` with ``blob`` in X-Blob; ``(status, body bytes)``, status None on no answer."""
    request = urllib.request.Request(url, headers={"X-Blob": blob})
    try:
        with urllib.request.urlopen(  # noqa: S310
            request, timeout=20, context=_ssl_context(ctx.http_verify)
        ) as answer:
            return answer.status, answer.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()
    except OSError:
        return None, b""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.base64Decode in a MOCK integration response template decodes a header to the same
    UTF-8 text from the padded standard form, the unpadded form, the URL-safe alphabet and the
    standard form with non-alphabet characters inserted, which it skips.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    apigw = ctx.client("apigateway")
    api_id = _rate_limited(lambda: apigw.create_rest_api(
        name=ctx.unique_name("sim2real-b64dec-"),
        description="sim2real base64Decode alphabet forms",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]

    def _delete_api() -> None:
        try:
            _rate_limited(lambda: apigw.delete_rest_api(restApiId=api_id))
        except ClientError as err:
            if err.response["Error"]["Code"] != "NotFoundException":
                raise

    ctx.on_cleanup(_delete_api)

    top = [r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"]
    assert len(top) == 1, f"a new REST API should have exactly one root resource, found {top!r}"
    leaf = _rate_limited(lambda: apigw.create_resource(
        restApiId=api_id, parentId=top[0], pathPart="blob"))["id"]
    _rate_limited(lambda: apigw.put_method(
        restApiId=api_id, resourceId=leaf, httpMethod="GET", authorizationType="NONE"))
    _rate_limited(lambda: apigw.put_method_response(
        restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode="200"))
    _rate_limited(lambda: apigw.put_integration(
        restApiId=api_id, resourceId=leaf, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'}))
    _rate_limited(lambda: apigw.put_integration_response(
        restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": "$util.base64Decode($input.params('X-Blob'))"}))
    deployment = _rate_limited(lambda: apigw.create_deployment(restApiId=api_id))["id"]
    _rate_limited(lambda: apigw.create_stage(
        restApiId=api_id, stageName=STAGE_NAME, deploymentId=deployment,
        tags={"sim2real": CHECK}))

    url = ctx.api_url(api_id, STAGE_NAME).rstrip("/") + "/blob"
    expected = PLAIN.encode("utf-8")
    standard = base64.b64encode(expected).decode("ascii")
    assert "+" in standard and "/" in standard and standard.endswith("="), (
        f"the sample's standard base64 must hold '+', '/' and padding, got {standard!r}"
    )
    url_safe = base64.urlsafe_b64encode(expected).decode("ascii")
    # '!' and '*' are in neither base64 alphabet.
    noisy = f"{standard[:4]}!{standard[4:10]}*{standard[10:]}"

    # A new stage answers 403 or 404 until it serves; poll the padded form until it is served.
    give_up = time.monotonic() + 120
    while True:
        status, body = _get_blob(ctx, url, standard)
        if status == 200 or time.monotonic() > give_up:
            break
        time.sleep(2)
    assert (status, body) == (200, expected), (
        f"the padded standard form {standard!r} should decode to {expected!r}, "
        f"got {status!r} {body[:200]!r}"
    )

    for label, blob in (("unpadded", standard.rstrip("=")), ("url-safe", url_safe),
                        ("noise-bearing", noisy)):
        assert blob != standard, f"the {label} form must differ from the standard one: {blob!r}"
        got = _get_blob(ctx, url, blob)
        assert got == (200, expected), (
            f"the {label} form {blob!r} should decode to the same {expected!r}, "
            f"got {got[0]!r} {got[1][:200]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""response-template-url-encode-form-encodes-reserved-characters."""
from __future__ import annotations

import json
import secrets
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-url-encode-form-encodes-reserved-characters"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_RESPONSE_TEMPLATE = (
    "#set($label = $input.params('x-label'))\n"
    '{"encoded": "$util.urlEncode($label)",'
    ' "roundTrip": "$util.escapeJavaScript($util.urlDecode($util.urlEncode($label)))",'
    ' "plain": "$util.escapeJavaScript($label)"}'
)


def _delete_or_missing(delete, *missing: str):
    """Cleanup that returns quietly only when the resource is already gone."""

    def cleanup() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return cleanup


def _throttle_safe(call, limit: int = 8):
    """call() with exponential backoff on TooManyRequestsException only."""
    for attempt in range(limit):
        try:
            return call()
        except ClientError as exc:
            throttled = exc.response["Error"]["Code"] == "TooManyRequestsException"
            if not throttled or attempt == limit - 1:
                raise
            time.sleep(min(8.0, 0.5 * 2**attempt))
    raise AssertionError("unreachable")


def _tls(ctx) -> ssl.SSLContext:
    """Verify the target's certificate, against ctx.http_verify's CA bundle when it names one."""
    verify = ctx.http_verify
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _sigv4_put(ctx, url: str, label: str):
    """PUT to the stage with SigV4 (execute-api) carrying the label header; (status, text)."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    akid, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert akid and secret, "the context supplied no access key pair for signing"
    headers = {"Content-Type": "application/json", "x-label": label}
    req = AWSRequest(method="PUT", url=url, data=b"{}", headers=headers)
    SigV4Auth(Credentials(akid, secret, env.get("AWS_SESSION_TOKEN")), "execute-api",
              ctx.region).add_auth(req)
    out = urllib.request.Request(url, data=b"{}", method="PUT", headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(out, timeout=20, context=_tls(ctx)) as answer:  # noqa: S310 - https stage URL
            return answer.status, answer.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError) as exc:
        return None, repr(exc)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.urlEncode in a response template form-encodes a header: a space becomes '+', and
    '&', '=', '/', '+', '?', '#' and '%' become percent escapes; urlDecode restores the original.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    ag = ctx.client("apigateway")
    api_id = _throttle_safe(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-urlencode-"),
        description="sim2real urlEncode response template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_delete_or_missing(
        lambda: _throttle_safe(lambda: ag.delete_rest_api(restApiId=api_id)), "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = _throttle_safe(lambda: ag.create_resource(restApiId=api_id, parentId=root,
                                                    pathPart="labels"))["id"]
    _throttle_safe(lambda: ag.put_method(
        restApiId=api_id, resourceId=res, httpMethod="PUT", authorizationType="AWS_IAM",
        requestParameters={"method.request.header.x-label": False}))
    _throttle_safe(lambda: ag.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="PUT", type="MOCK",
        passthroughBehavior="NEVER", requestTemplates={"application/json": '{"statusCode": 200}'}))
    _throttle_safe(lambda: ag.put_method_response(
        restApiId=api_id, resourceId=res, httpMethod="PUT", statusCode="200"))
    _throttle_safe(lambda: ag.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="PUT", statusCode="200",
        selectionPattern="", responseTemplates={"application/json": _RESPONSE_TEMPLATE}))

    stage = "u" + secrets.token_hex(4)
    _throttle_safe(lambda: ag.create_deployment(restApiId=api_id, stageName=stage))

    tag = secrets.token_hex(3)
    label = f"box {tag} a&b=c/d+e?f#g%h"
    # Form encoding as application/x-www-form-urlencoded defines it, for these ASCII characters.
    want = urllib.parse.quote_plus(label, safe="")
    url = f"{ctx.rest_api_url(api_id, stage)}/labels"

    deadline = time.monotonic() + 180.0
    while True:
        status, text = _sigv4_put(ctx, url, label)
        if status == 200:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"PUT {url} never answered 200 in 180s: {status!r} {text[:300]!r}")
        time.sleep(2.0)

    try:
        body = json.loads(text)
    except ValueError as exc:
        raise AssertionError(f"the rendered template is not JSON: {text[:400]!r}") from exc
    assert body.get("plain") == label, (
        f"control: the header must reach the template unchanged as {label!r}; got "
        f"{body.get('plain')!r}"
    )
    assert body.get("encoded") == want, (
        f"$util.urlEncode({label!r}) should be {want!r}; the stage rendered {body.get('encoded')!r}"
    )
    assert body.get("roundTrip") == label, (
        f"urlDecode(urlEncode(label)) should restore {label!r}; got {body.get('roundTrip')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""custom-gateway-responses-reshape-policy-and-signature-refusals."""
from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import time
import urllib.parse

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-gateway-responses-reshape-policy-and-signature-refusals"
GROUP = "gateway-responses"
SERVICES = ["apigateway"]

_TEMPLATE = '{"refusal":"%s","type":"$context.error.responseType"}'


def _drop_api(apigw, api_id):
    """DeleteRestApi admits one call per 30 s per account; a rate refusal is retried with backoff."""
    pause = 2.0
    for _ in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"REST API still present after 8 delete attempts (id length {len(api_id)})")


def _mock(apigw, api_id, parent, part, auth="NONE"):
    rid = apigw.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    apigw.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET", authorizationType=auth)
    apigw.put_integration(restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": json.dumps({"at": part})})


def _keys(ctx):
    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "the run's environment carried no key pair to sign the stage call with"
    return key, secret, env.get("AWS_SESSION_TOKEN")


def _sigv4(url, key, secret, token, region, when):
    """SigV4 headers for an empty-bodied GET of ``url``, dated ``when``."""
    parts = urllib.parse.urlsplit(url)
    amz_date, day = when.strftime("%Y%m%dT%H%M%SZ"), when.strftime("%Y%m%d")
    headers = {"host": parts.netloc, "x-amz-date": amz_date}
    if token:
        headers["x-amz-security-token"] = token
    signed = ";".join(sorted(headers))
    canonical = "\n".join([
        "GET", urllib.parse.quote(parts.path or "/", safe="/-_.~"), parts.query,
        "".join(f"{k}:{headers[k]}\n" for k in sorted(headers)), signed,
        hashlib.sha256(b"").hexdigest(),
    ])
    scope = f"{day}/{region}/execute-api/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope,
                         hashlib.sha256(canonical.encode()).hexdigest()])
    k = ("AWS4" + secret).encode()
    for piece in (day, region, "execute-api", "aws4_request"):
        k = hmac.new(k, piece.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    headers["Authorization"] = (f"AWS4-HMAC-SHA256 Credential={key}/{scope}, "
                                f"SignedHeaders={signed}, Signature={sig}")
    return headers


def _get(ctx, url, *, secret_suffix="", signed_at=None, signed=True):
    """GET ``url``; signed with the run's keys (a wrong secret when ``secret_suffix`` is set, an
    old timestamp when ``signed_at`` is given), or unsigned."""
    headers = {"Accept": "application/json"}
    if signed:
        key, secret, token = _keys(ctx)
        when = signed_at or datetime.datetime.now(datetime.timezone.utc)
        headers.update(_sigv4(url, key, secret + secret_suffix, token, ctx.region, when))
    r = requests.get(url, headers=headers, timeout=20, verify=ctx.http_verify)
    return r.status_code, r.headers.get("x-refusal"), r.text


def _settled(ctx, url, want, runs=4, **kw):
    """Poll until ``runs`` consecutive calls answer ``want``; RAISES with the last answer."""
    deadline = time.monotonic() + 240
    streak, last = 0, None
    while streak < runs:
        last = _get(ctx, url, **kw)
        streak = streak + 1 if last == want else 0
        if streak < runs:
            if time.monotonic() > deadline:
                raise AssertionError(f"{url.rsplit('/', 1)[-1]}: never {runs} x {want!r}; last {last!r}")
            time.sleep(1 if streak else 2)
    return last


def _shaped(kind):
    return json.dumps({"refusal": kind.lower(), "type": kind}, separators=(",", ":"))


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Customized ACCESS_DENIED and INVALID_SIGNATURE gateway responses replace the status, add the
    header and render the body for a resource-policy deny and for a wrong-secret or hour-old
    signature (INVALID_SIGNATURE, not EXPIRED_TOKEN); permitted calls and default types are kept.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/supported-gateway-response-types.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-gwdeny-"),
                                   description="sim2real custom deny responses",
                                   endpointConfiguration={"types": ["REGIONAL"]},
                                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    arn = f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke", "Resource": f"{arn}/*"},
        {"Effect": "Deny", "Principal": "*", "Action": "execute-api:Invoke",
         "Resource": f"{arn}/*/GET/sealed"},
    ]}
    apigw.update_rest_api(restApiId=api_id, patchOperations=[
        {"op": "replace", "path": "/policy", "value": json.dumps(policy)}])
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    _mock(apigw, api_id, root, "open")
    _mock(apigw, api_id, root, "sealed")
    _mock(apigw, api_id, root, "signed", auth="AWS_IAM")
    for kind, status in (("ACCESS_DENIED", "451"), ("INVALID_SIGNATURE", "401"),
                         ("EXPIRED_TOKEN", "419")):
        apigw.put_gateway_response(
            restApiId=api_id, responseType=kind, statusCode=status,
            responseParameters={"gatewayresponse.header.x-refusal": f"'{kind.lower()}'"},
            responseTemplates={"application/json": _TEMPLATE % kind.lower()},
        )
    stage = "guarded"
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    base = ctx.api_url(api_id, stage)

    _settled(ctx, f"{base}/open", (200, None, json.dumps({"at": "open"})), signed=False)
    _settled(ctx, f"{base}/signed", (200, None, json.dumps({"at": "signed"})))

    denied = _get(ctx, f"{base}/sealed", signed=False)
    assert denied == (451, "access_denied", _shaped("ACCESS_DENIED")), (
        f"the policy-denied method answered {denied!r}"
    )
    wrong = _get(ctx, f"{base}/signed", secret_suffix="x")
    assert wrong == (401, "invalid_signature", _shaped("INVALID_SIGNATURE")), (
        f"a wrong-secret signature answered {wrong!r}"
    )
    # A signature dated an hour back falls outside the accepted clock skew.
    stale_at = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
    stale = _get(ctx, f"{base}/signed", signed_at=stale_at)
    assert stale == (401, "invalid_signature", _shaped("INVALID_SIGNATURE")), (
        f"a signature dated an hour back answered {stale!r}"
    )
    unsigned = _get(ctx, f"{base}/signed", signed=False)
    # The default answer to an unsigned call of an AWS_IAM method ends in a newline.
    assert unsigned == (403, None, '{"message":"Missing Authentication Token"}\n'), (
        f"an unsigned call to the AWS_IAM method answered {unsigned!r}"
    )
    again = _get(ctx, f"{base}/signed")
    assert again == (200, None, json.dumps({"at": "signed"})), (
        f"a correctly signed call after the refusals answered {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

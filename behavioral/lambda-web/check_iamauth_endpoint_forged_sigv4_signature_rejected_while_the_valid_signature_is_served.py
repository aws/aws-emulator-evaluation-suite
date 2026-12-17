"""iamauth-endpoint-forged-sigv4-signature-rejected-while-the-valid-signature-is-served."""
from __future__ import annotations

import hashlib
import io
import json
import re
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iamauth-endpoint-forged-sigv4-signature-rejected-while-the-valid-signature-is-served"
GROUP = "auth"
SERVICES = ["lambda-web"]

_ENDPOINT = "guarded"
_READY_WAIT_S = 300.0

_SERVER_JS = """\
const http = require('node:http');
const [host, port] = (process.env.AWS_LAMBDA_HTTP_ENDPOINT || 'localhost:3000').split(':');
http.createServer((req, res) => {
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('served ' + req.method + ' ' + req.url);
}).listen(Number(port), host);
"""
_SERVED_BODY = "served GET /probe"
# The refusal page names the request id the response's lambda-web-request-id header carries.
_REFUSAL_PAGE = (
    "<!DOCTYPE html>\n<html>\n<head>\n    <title>HTTP Error 403</title>\n</head>\n<body>\n"
    "    <h1>403 Forbidden</h1>\n    <p>You are not authorized to access this endpoint.</p>\n"
    "    <p>Request ID: {request_id}</p>\n</body>\n</html>"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tls_context(verify) -> ssl.SSLContext:
    """The TLS context ``ctx.http_verify`` asks for: a CA bundle path, the default trust, or off."""
    context = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _wait_s(ctx, cap_s: float) -> float:
    """A wait's length: ``cap_s``, cut to the runner's remaining time less a margin, floor 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _poll(ctx, observe, done, what: str, cap_s: float = _READY_WAIT_S):
    """The first ``observe()`` value ``done`` accepts; raises naming ``what`` and the last value."""
    deadline = time.monotonic() + _wait_s(ctx, cap_s)
    delay = 1.0
    while True:
        value = observe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in time; last value {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _code_zip() -> bytes:
    """A deployment package holding only index.js."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("index.js", date_time=(2020, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        zf.writestr(info, _SERVER_JS)
    return buf.getvalue()


def _delete_function_and_wait(ctx, lw, name: str) -> None:
    """Delete the web function and wait until it reads not found, so its role outlives it."""
    try:
        lw.delete_web_function(functionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _wait_s(ctx, 240.0)
    while True:
        try:
            state = lw.get_web_function(functionName=name)["state"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"web function still present in state {state!r} after its delete")
        time.sleep(2.0)


def _create_function(lw, attempts: int = 8, **kwargs):
    """CreateWebFunction, retried with backoff only while a new execution role is not assumable."""
    for attempt in range(attempts):
        try:
            return lw.create_web_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "ValidationException" and "role" in err["Message"].lower()
            if not propagating or attempt == attempts - 1:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError("unreachable")


def _signed_headers(ctx, url: str) -> dict:
    """The headers of a SigV4 signature (service ``lambda``) over a GET of ``url``."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url,
                     headers={"X-Amz-Content-SHA256": hashlib.sha256(b"").hexdigest()})
    SigV4Auth(creds, "lambda", ctx.region).add_auth(req)
    return dict(req.headers.items())


def _get(ctx, url: str, headers: dict):
    """GET ``url``: ``(status, lowercased response headers, body text)``; errors are returned."""
    req = urllib.request.Request(url, method="GET", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls_context(ctx.http_verify)) as resp:  # noqa: S310
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, exc.read().decode()
    except urllib.error.URLError as exc:
        return None, {}, f"unreachable: {exc.reason}"


def _forge(headers: dict) -> dict:
    """The same headers with only the Authorization signature replaced by 64 zeros."""
    auth = headers["Authorization"]
    forged = re.sub(r"Signature=[0-9a-f]{64}$", "Signature=" + "0" * 64, auth)
    assert forged != auth, f"no SigV4 signature to replace in {auth.split(',')[0]!r}"
    return {**headers, "Authorization": forged}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An IamAuth endpoint answers a request whose SigV4 signature cannot verify with its 403 page
    naming the request id, while the same request correctly signed is served before and after.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/web-functions-endpoint-access-control.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    lw = ctx.client("lambda-web")
    role_name = ctx.unique_name("sim2real-behav-lwsig-role-")
    bucket = ctx.unique_name("sim2real-behav-lwsig-")
    function_name = ctx.unique_name("sim2real-behav-lwsig-fn-")

    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK[:200]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role_name}", (
        f"CreateRole returned ARN {role_arn!r}, not the role's own ARN"
    )

    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": ["s3:GetObject", "s3:GetObjectVersion"],
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))
    version_id = s3.put_object(Bucket=bucket, Key="app.zip", Body=_code_zip())["VersionId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.delete_object(Bucket=bucket, Key="app.zip", VersionId=version_id),
        "NoSuchKey", "NoSuchVersion",
    ))

    _create_function(
        lw,
        functionName=function_name,
        revisionConfig={
            "buildConfig": {
                "codeConfig": {"s3Object": {"bucket": bucket, "key": "app.zip"}},
                "runtimeConfig": {"runtime": "nodejs24.x"},
            },
            "serviceConfig": {"executionRoleArn": role_arn},
        },
        endpointConfig={"endpointName": _ENDPOINT, "endpointType": "HomeRegion",
                        "authType": "IamAuth"},
        tags={"sim2real": CHECK[:200]},
    )
    ctx.on_cleanup(lambda: _delete_function_and_wait(ctx, lw, function_name))

    endpoint = _poll(
        ctx,
        lambda: lw.get_web_function_endpoint(functionName=function_name, endpointName=_ENDPOINT),
        lambda e: e["state"] in ("Active", "Failed"), "the endpoint reaching a terminal state",
    )
    assert endpoint["state"] == "Active", (
        f"endpoint ended {endpoint['state']!r} ({endpoint.get('stateReason')!r}), expected Active"
    )
    url = ctx.endpoint_url(endpoint["domainName"]) + "/probe"

    # Positive control: the valid signature is served once the new domain answers.
    _, _, body = _poll(ctx, lambda: _get(ctx, url, _signed_headers(ctx, url)),
                       lambda r: r[0] == 200, "a validly signed GET being served")
    assert body == _SERVED_BODY, f"validly signed GET answered {body!r}, expected {_SERVED_BODY!r}"

    # The negative: the identical request with only its signature forged, sent once.
    status, headers, body = _get(ctx, url, _forge(_signed_headers(ctx, url)))
    request_id = headers.get("lambda-web-request-id", "")
    assert re.fullmatch(r"[A-Z0-9]{26}", request_id), (
        f"the refusal's lambda-web-request-id header is {request_id!r}, expected 26 [A-Z0-9]"
    )
    expected = _REFUSAL_PAGE.format(request_id=request_id)
    assert (status, body) == (403, expected), (
        f"forged-signature GET answered {status} {body!r}, expected 403 {expected!r}"
    )
    assert _SERVED_BODY not in body, f"the server's own text reached the refused caller: {body!r}"

    # The same request signed correctly is still served after the refusal.
    status, _, body = _get(ctx, url, _signed_headers(ctx, url))
    assert (status, body) == (200, _SERVED_BODY), (
        f"validly signed GET after the refusal answered {status} {body!r}, expected 200"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

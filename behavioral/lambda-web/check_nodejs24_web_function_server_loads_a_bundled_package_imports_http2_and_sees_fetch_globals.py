"""nodejs24-web-function-server-loads-a-bundled-package-imports-http2-and-sees-fetch-globals."""
from __future__ import annotations

import hashlib
import io
import json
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

CHECK = "nodejs24-web-function-server-loads-a-bundled-package-imports-http2-and-sees-fetch-globals"
GROUP = "endpoint-invocation"
SERVICES = ["lambda-web"]

_RUNTIME = "nodejs24.x"
_ENDPOINT = "main"
_READY_WAIT_S = 300.0

# The server reports what the runtime gave it: a bundled CommonJS package, an ES import of a
# built-in module, and the WHATWG fetch globals.
_SERVER_JS = """\
const http = require('node:http');
const [host, port] = (process.env.AWS_LAMBDA_HTTP_ENDPOINT || 'localhost:3000').split(':');
http.createServer(async (req, res) => {
  const report = { required: require('greeting') };
  try {
    const h2 = await import('node:http2');
    report.imported = typeof h2.connect === 'function' ? 'ok' : 'no-connect';
  } catch (err) {
    report.imported = 'failed:' + err.code;
  }
  report.fetch = typeof fetch;
  report.Request = typeof Request;
  report.Response = typeof Response;
  report.Headers = typeof Headers;
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify(report));
}).listen(Number(port), host);
"""
_PACKAGE_FILES = {
    "node_modules/greeting/package.json": '{"name": "greeting", "version": "1.0.0", "main": "index.js"}\n',
    "node_modules/greeting/index.js": "module.exports = 'hello';\n",
}
_EXPECTED_REPORT = {
    "required": "hello",
    "imported": "ok",
    "fetch": "function",
    "Request": "function",
    "Response": "function",
    "Headers": "function",
}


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
    """A deployment package holding index.js and the one-line bundled package."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in {"index.js": _SERVER_JS, **_PACKAGE_FILES}.items():
            info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            zf.writestr(info, text)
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


def _signed_get(ctx, url: str):
    """A SigV4-signed (service ``lambda``) GET of ``url``: ``(status, body text)``."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url,
                     headers={"X-Amz-Content-SHA256": hashlib.sha256(b"").hexdigest()})
    SigV4Auth(creds, "lambda", ctx.region).add_auth(req)
    http_req = urllib.request.Request(url, method="GET", headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(http_req, timeout=30, context=_tls_context(ctx.http_verify)) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except urllib.error.URLError as exc:
        return None, f"unreachable: {exc.reason}"


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A nodejs24.x web function's server can require a package bundled in node_modules, import
    node:http2 dynamically and use fetch, Request, Response and Headers as globals.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/web-functions-nodejs.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    lw = ctx.client("lambda-web")
    role_name = ctx.unique_name("sim2real-behav-lwrt-role-")
    bucket = ctx.unique_name("sim2real-behav-lwrt-")
    function_name = ctx.unique_name("sim2real-behav-lwrt-fn-")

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

    created = _create_function(
        lw,
        functionName=function_name,
        revisionConfig={
            "buildConfig": {
                "codeConfig": {"s3Object": {"bucket": bucket, "key": "app.zip"}},
                "runtimeConfig": {"runtime": _RUNTIME},
            },
            "serviceConfig": {"executionRoleArn": role_arn},
        },
        endpointConfig={"endpointName": _ENDPOINT, "endpointType": "HomeRegion",
                        "authType": "IamAuth"},
        tags={"sim2real": CHECK[:200]},
    )
    ctx.on_cleanup(lambda: _delete_function_and_wait(ctx, lw, function_name))
    revision_id = created["revision"]["revisionId"]

    revision = _poll(
        ctx,
        lambda: lw.get_web_function_revision(functionName=function_name, revisionId=revision_id),
        lambda r: r["state"] in ("Active", "Failed"), "the revision reaching a terminal state",
    )
    assert revision["state"] == "Active", (
        f"revision ended {revision['state']!r} ({revision.get('stateReason')!r}), expected Active"
    )
    runtime = revision["buildConfig"]["runtimeConfig"]["runtime"]
    assert runtime == _RUNTIME, f"revision reads back runtime {runtime!r}, expected {_RUNTIME!r}"

    endpoint = _poll(
        ctx,
        lambda: lw.get_web_function_endpoint(functionName=function_name, endpointName=_ENDPOINT),
        lambda e: e["state"] in ("Active", "Failed"), "the endpoint reaching a terminal state",
    )
    assert endpoint["state"] == "Active", (
        f"endpoint ended {endpoint['state']!r} ({endpoint.get('stateReason')!r}), expected Active"
    )

    url = ctx.endpoint_url(endpoint["domainName"]) + "/report"
    status, body = _poll(ctx, lambda: _signed_get(ctx, url), lambda r: r[0] == 200,
                         "a signed GET of the new endpoint being served")
    try:
        report = json.loads(body)
    except ValueError as exc:
        raise AssertionError(f"the server's answer is not JSON: {body!r}") from exc
    assert report == _EXPECTED_REPORT, (
        f"the server reported {report!r}, expected {_EXPECTED_REPORT!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

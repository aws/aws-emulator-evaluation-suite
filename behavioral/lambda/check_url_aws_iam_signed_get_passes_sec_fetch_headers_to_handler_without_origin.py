"""url-aws-iam-signed-get-passes-sec-fetch-headers-to-handler-without-origin."""
from __future__ import annotations

import io
import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "url-aws-iam-signed-get-passes-sec-fetch-headers-to-handler-without-origin"
GROUP = "function-urls"
SERVICES = ["lambda"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_LOGS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

_SOURCE = '''import json


def handler(event, context):
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({"headers": event.get("headers") or {}}),
    }
'''



def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 6, interval_s: float = 5.0,
                    budget_s: float = 300.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _budget(ctx, want_s: float, floor_s: float = 20.0) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(floor_s, min(want_s, left - 60.0))


def _zip_source() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _exec_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-urlsf-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::\d{12}:role/" + re.escape(name), arn), (
        f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    )
    iam.attach_role_policy(RoleName=name, PolicyArn=_LOGS_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_LOGS_POLICY), "NoSuchEntity"
    ))
    return arn


def _create_function(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _wait_active(ctx, lam, name: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 180.0)
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get("State") == "Active":
            return cfg
        if cfg.get("State") == "Failed":
            raise AssertionError(f"function went to Failed: {cfg.get('StateReasonCode')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"function never reached Active; last State {cfg.get('State')!r}")
        time.sleep(2)


def _tls(ctx) -> ssl.SSLContext:
    verify = ctx.http_verify
    if verify is False:
        tls = ssl.create_default_context()
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        return tls
    if isinstance(verify, str) and verify:
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _caller_credentials(ctx) -> Credentials:
    """This run's credentials, from ctx.subprocess_env(), to sign raw HTTP requests with."""
    env = ctx.subprocess_env()
    akid, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert akid and secret, "ctx.subprocess_env() carried no credentials to sign with"
    return Credentials(akid, secret, env.get("AWS_SESSION_TOKEN"))


def _signed_get(ctx, url: str, extra: dict) -> tuple[int, dict, bytes]:
    """A GET to ``url`` signed for lambda with this run's credentials, carrying ``extra``."""
    creds = _caller_credentials(ctx)
    target, route = ctx.endpoint_route(url)
    unsigned = AWSRequest(method="GET", url=url, headers=dict(extra))
    SigV4Auth(creds, "lambda", ctx.region).add_auth(unsigned)
    headers = {**dict(unsigned.headers.items()), **route}
    req = urllib.request.Request(target, method="GET", headers=headers)
    try:
        resp = urllib.request.urlopen(req, timeout=30, context=_tls(ctx))
    except urllib.error.HTTPError as exc:
        resp = exc
    with resp:
        return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A signed GET to an AWS_IAM function URL with no CORS configuration, carrying Sec-Fetch-Site
    cross-site and Sec-Fetch-Mode cors and no Origin, is served 200 by the handler, whose event
    holds both headers as sent and no origin header.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-urlsf-")

    role_arn = _exec_role(ctx, iam)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    created = _create_function(
        lam, FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": _zip_source()}, Timeout=10, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"arn:aws[a-z-]*:lambda:[a-z0-9-]+:\d{12}:function:" + re.escape(fn),
                        created["FunctionArn"]), (
        f"CreateFunction returned an ARN of unexpected shape: {created['FunctionArn']!r}"
    )
    _wait_active(ctx, lam, fn)

    url_cfg = lam.create_function_url_config(FunctionName=fn, AuthType="AWS_IAM")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=fn),
                             "ResourceNotFoundException"))
    url = url_cfg["FunctionUrl"]
    parts = urllib.parse.urlsplit(url)
    labels = (parts.hostname or "").split(".")
    assert (parts.scheme, parts.path, parts.query) == ("https", "/", ""), (
        f"FunctionUrl has an unexpected form: {url!r}"
    )
    assert re.fullmatch(r"[a-z0-9]{32}", labels[0]) and labels[1:3] == ["lambda-url", ctx.region], (
        f"FunctionUrl host labels are {labels[:3]!r}, expected <url-id>.lambda-url.<region>"
    )
    assert "Cors" not in url_cfg, f"no Cors was sent, yet the config holds {url_cfg.get('Cors')!r}"

    # A new URL can answer 403 until its configuration has propagated; the control GET polls it.
    nonce = ctx.unique_name("n")
    deadline = time.monotonic() + _budget(ctx, 90.0)
    while True:
        status, _, body = _signed_get(ctx, url, {"X-Request-Nonce": nonce})
        if status == 200:
            break
        if status != 403 or time.monotonic() > deadline:
            raise AssertionError(f"signed control GET answered {status}: {body[:300]!r}")
        time.sleep(2)
    plain = json.loads(body)["headers"]
    assert plain.get("x-request-nonce") == nonce, (
        f"control event headers lack the sent nonce: {sorted(plain)!r}"
    )
    assert "sec-fetch-site" not in plain and "sec-fetch-mode" not in plain, (
        f"control GET sent no Sec-Fetch headers, yet the event holds {sorted(plain)!r}"
    )

    nonce2 = ctx.unique_name("n")
    status, resp_headers, body = _signed_get(ctx, url, {
        "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "cors", "X-Request-Nonce": nonce2,
    })
    assert status == 200, f"signed GET with Sec-Fetch headers answered {status}: {body[:300]!r}"
    seen = json.loads(body)["headers"]
    assert seen.get("x-request-nonce") == nonce2, (
        f"event headers do not carry this request's nonce: {sorted(seen)!r}"
    )
    assert seen.get("sec-fetch-site") == "cross-site", (
        f"event sec-fetch-site is {seen.get('sec-fetch-site')!r}, expected 'cross-site'"
    )
    assert seen.get("sec-fetch-mode") == "cors", (
        f"event sec-fetch-mode is {seen.get('sec-fetch-mode')!r}, expected 'cors'"
    )
    assert "origin" not in seen, f"no Origin was sent, yet the event holds {seen.get('origin')!r}"
    acao = resp_headers.get("access-control-allow-origin")
    assert acao is None, f"a URL with no Cors answered Access-Control-Allow-Origin {acao!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

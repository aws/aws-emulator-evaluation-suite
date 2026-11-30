"""payload-1-0-repeated-header-is-single-valued-in-headers."""
from __future__ import annotations

import http.client
import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile
from urllib.parse import urlsplit

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "payload-1-0-repeated-header-is-single-valued-in-headers"
GROUP = "invoke"
SERVICES = ['apigatewayv2']

TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}
TAGS_KV = [{"Key": k, "Value": v} for k, v in TAGS.items()]

#: Bounded wait for a route, stage or log record to become observable.
_CONVERGE_WAIT_S = 60

_ECHO_CODE = """
import json
def lambda_handler(event, context):
    return {"statusCode": 200, "headers": {"Content-Type": "application/json"}, "body": json.dumps(event)}
"""


def _tolerant(fn, code):
    """Teardown that tolerates exactly the service's own not-found code."""
    def run_it():
        try:
            fn()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != code:
                raise
    return run_it


def _create_role(ctx, services, actions=()):
    """A role the given service principals assume, with logs (and ``actions``) allowed."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-behav-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": list(services)}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                          Path="/sim2real/", Tags=TAGS_KV)["Role"]["Arn"]

    def _cleanup_role():
        try:
            for pn in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
                iam.delete_role_policy(RoleName=role_name, PolicyName=pn)
            iam.delete_role(RoleName=role_name)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
                raise

    ctx.on_cleanup(_cleanup_role)
    statements = [{"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                                  "logs:PutLogEvents"], "Resource": "*"}]
    if actions:
        statements.append({"Effect": "Allow", "Action": list(actions), "Resource": "*"})
    iam.put_role_policy(RoleName=role_name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    return arn


def _delete_lambda_log_group(ctx, function_name):
    """Delete the log group Lambda creates on a function's first log line; none is fine."""
    try:
        ctx.client("logs").delete_log_group(logGroupName=f"/aws/lambda/{function_name}")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
            raise


def _create_lambda(ctx, handler_code):
    """A python Lambda the gateway may invoke; returns {name, arn}."""
    role_arn = _create_role(ctx, ["lambda.amazonaws.com"])
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-behav-fn-")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", handler_code)
    kwargs = {"FunctionName": name, "Runtime": "python3.12", "Role": role_arn,
              "Handler": "lambda_function.lambda_handler", "Code": {"ZipFile": buf.getvalue()},
              "Timeout": 30, "MemorySize": 128, "Tags": dict(TAGS)}
    ctx.on_cleanup(lambda: _delete_lambda_log_group(ctx, name))
    deadline = time.monotonic() + 40  # a new role is assumable after IAM propagation
    while True:
        try:
            arn = lam.create_function(**kwargs)["FunctionArn"]
            break
        except ClientError as exc:
            if "cannot be assumed" not in str(exc) or time.monotonic() >= deadline:
                raise
            time.sleep(3)
    ctx.on_cleanup(_tolerant(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + 60
    while lam.get_function_configuration(FunctionName=name).get("State") != "Active":
        if time.monotonic() >= deadline:
            raise AssertionError(f"lambda {name} not Active within 60s")
        time.sleep(2)
    lam.add_permission(FunctionName=name, StatementId="apigw-invoke",
                       Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:*/*")
    return {"name": name, "arn": arn}


def _create_http_api(ctx, **extra):
    agw = ctx.client("apigatewayv2")
    api_id = agw.create_api(Name=ctx.unique_name("sim2real-behav-httpapi-"), ProtocolType="HTTP",
                            Tags=TAGS, **extra)["ApiId"]
    ctx.on_cleanup(_tolerant(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    return api_id


def _lambda_api(ctx, fn_arn, route_keys, payload="2.0", **stage):
    """An HTTP API, IAM-authorized throughout, whose routes proxy to ``fn_arn`` on an
    auto-deployed $default stage."""
    agw = ctx.client("apigatewayv2")
    api_id = _create_http_api(ctx)
    integ = agw.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=fn_arn,
                                   IntegrationMethod="POST", PayloadFormatVersion=payload)
    for key in route_keys:
        agw.create_route(ApiId=api_id, RouteKey=key, AuthorizationType="AWS_IAM",
                         Target=f"integrations/{integ['IntegrationId']}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, **stage)
    return api_id


def _ssl_context(verify):
    """The TLS trust ctx.http_verify names: False -> unverified, a path -> that CA bundle."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _iam_auth_headers(ctx, method, url):
    """SigV4 Authorization and X-Amz-Date for ``url``, signed with the account's own credentials."""
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method=method, url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    return dict(req.headers)


def _http(ctx, method, url, body=None, headers=None):
    """(status, lowercased headers, body text) of one SigV4-signed request; redirects followed."""
    merged = dict(_iam_auth_headers(ctx, method, url))
    merged.update(headers or {})
    req = urllib.request.Request(url, data=body, method=method, headers=merged)
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read().decode()


def _poll_http(ctx, method, url, want, body=None, headers=None):
    """Repeat the request until it answers ``want`` (route and auto-deploy propagation)."""
    deadline = time.monotonic() + _CONVERGE_WAIT_S
    last = None
    while time.monotonic() < deadline:
        try:
            last = _http(ctx, method, url, body=body, headers=headers)
        except OSError as exc:  # connect warm-up; retried within the budget
            last = (None, {}, repr(exc))
        if last[0] == want:
            return last
        time.sleep(2)
    raise AssertionError(f"{method} {url} never answered {want}; last {last[0]!r}: {last[2][:300]!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Under payload format 1.0 a request header sent twice keeps the LAST value in ``headers``,
    and keeps both values, in order, in ``multiValueHeaders``."""
    fn = _create_lambda(ctx, _ECHO_CODE)
    api_id = _lambda_api(ctx, fn["arn"], ["GET /v1"], payload="1.0")
    url = urlsplit(f"{ctx.api_url(api_id, '$default')}/v1")
    _poll_http(ctx, "GET", url.geturl(), 200)
    signed = _iam_auth_headers(ctx, "GET", url.geturl())
    conn_cls = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
    kwargs = {"context": _ssl_context(ctx.http_verify)} if url.scheme == "https" else {}
    conn = conn_cls(url.hostname, url.port, timeout=15, **kwargs)
    conn.putrequest("GET", url.path)
    for name, value in signed.items():
        conn.putheader(name, value)
    conn.putheader("X-Dup", "one")
    conn.putheader("X-Dup", "two")
    conn.endheaders()
    resp = conn.getresponse()
    event = json.loads(resp.read())
    conn.close()
    assert resp.status == 200, f"GET /v1 answered {resp.status}"
    multi = {k.lower(): v for k, v in (event.get("multiValueHeaders") or {}).items()}
    single = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    assert multi.get("x-dup") == ["one", "two"], f"multiValueHeaders x-dup: {multi.get('x-dup')!r}"
    assert single.get("x-dup") == "two", (
        f"headers x-dup must keep only the last sent value 'two', got {single.get('x-dup')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

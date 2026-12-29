"""http-api-default-route-receives-the-cors-preflight-and-the-answer-carries-the-cors-headers."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-default-route-receives-the-cors-preflight-and-the-answer-carries-the-cors-headers"
GROUP = 'cors'
SERVICES = ['apigatewayv2']

_ORIGIN = "https://app.example.com"
_PREFLIGHT = {"Origin": _ORIGIN, "Access-Control-Request-Method": "POST",
              "Access-Control-Request-Headers": "content-type"}

TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}
TAGS_KV = [{"Key": k, "Value": v} for k, v in TAGS.items()]

# A Lambda proxy integration echoing what API Gateway routed, with no CORS headers of its own.
_ROUTE_ECHO_CODE = """
import json
def lambda_handler(event, context):
    return {
        "statusCode": 200,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps({"routeKey": event.get("routeKey"), "rawPath": event.get("rawPath"),
                            "method": event["requestContext"]["http"]["method"]}),
    }
"""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is the response under test: hand it back as-is, never follow it."""

    def redirect_request(self, *args, **kwargs):
        return None


def _ssl_context(ctx):
    """The TLS context for this check's HTTP calls, from ``ctx.http_verify``."""
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _http(ctx, method, url, headers=None):
    """One request, redirects not followed. Returns (status, lower-cased headers, body_str)."""
    opener = urllib.request.build_opener(
        _NoRedirect, urllib.request.HTTPSHandler(context=_ssl_context(ctx))
    )
    req = urllib.request.Request(url, method=method, headers=headers or {})
    try:
        with opener.open(req, timeout=15) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode()


def _create_lambda_role(ctx):
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-behav-role-lambda-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Path="/sim2real/",
        Tags=TAGS_KV,
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    return arn


def _delete_lambda_log_group(ctx, function_name):
    """Delete the log group Lambda creates on a function's first log line; one never created is fine."""
    try:
        ctx.client("logs").delete_log_group(logGroupName=f"/aws/lambda/{function_name}")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
            raise


def _create_backend(ctx, api_id):
    """A python Lambda echoing the routed request, invokable by this API; returns its ARN."""
    role_arn = _create_lambda_role(ctx)
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-behav-fn-")
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", _ROUTE_ECHO_CODE)
    kwargs = {
        "FunctionName": name,
        "Runtime": "python3.12",
        "Role": role_arn,
        "Handler": "lambda_function.lambda_handler",
        "Code": {"ZipFile": zip_buf.getvalue()},
        "Timeout": 10,
        "MemorySize": 128,
        "Tags": dict(TAGS),
    }
    ctx.on_cleanup(lambda: _delete_lambda_log_group(ctx, name))
    deadline = time.monotonic() + 60
    while True:
        try:
            arn = lam.create_function(**kwargs)["FunctionArn"]
            break
        except ClientError as e:
            # IAM propagation: a freshly created role is not yet assumable by Lambda.
            if "cannot be assumed" in str(e) and time.monotonic() < deadline:
                time.sleep(2)
                continue
            raise
    ctx.on_cleanup(lambda: lam.delete_function(FunctionName=name))
    deadline = time.monotonic() + 60
    while True:
        state = lam.get_function_configuration(FunctionName=name).get("State")
        if state == "Active":
            break
        if time.monotonic() >= deadline:
            raise AssertionError(f"lambda did not become Active within 60s (last {state!r})")
        time.sleep(2.0)
    lam.add_permission(
        FunctionName=name,
        StatementId="apigw-invoke",
        Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/*",
    )
    return arn


def _poll_http(ctx, method, url, want, headers=None, timeout_s=120):
    """Poll until status == want, absorbing DNS and auto-deploy settling."""
    status, hdrs, body = None, {}, ""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            status, hdrs, body = _http(ctx, method, url, headers=headers)
        except (urllib.error.URLError, TimeoutError, OSError):  # DNS/connect warm-up
            time.sleep(2)
            continue
        if status == want:
            break
        time.sleep(2)
    return status, hdrs, body


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With a CORS configuration and a ``$default`` route, a preflight goes to the route's Lambda
    integration: the answer is the function's own 200 body for OPTIONS, and API Gateway adds the
    configured CORS headers to it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-cors.html
    """
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(
        Name=ctx.unique_name("sim2real-behav-httpapi-"),
        ProtocolType="HTTP",
        Tags=TAGS,
        CorsConfiguration={
            "AllowOrigins": [_ORIGIN],
            "AllowMethods": ["GET", "POST"],
            "AllowHeaders": ["content-type"],
            "MaxAge": 300,
        },
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(lambda: agw.delete_api(ApiId=api_id))
    fn_arn = _create_backend(ctx, api_id)
    integ_id = agw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationUri=fn_arn,
        IntegrationMethod="POST",
        PayloadFormatVersion="2.0",
    )["IntegrationId"]
    agw.create_route(ApiId=api_id, RouteKey="$default", Target=f"integrations/{integ_id}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=TAGS)
    url = f"{ctx.stage_url(api['ApiEndpoint'], '$default')}/orders"

    status, hdrs, body = _poll_http(ctx, "OPTIONS", url, 200, headers=_PREFLIGHT)
    assert status == 200, (
        f"the preflight must reach the $default route's function and answer its 200, got "
        f"{status!r} {body[:200]!r} {hdrs!r}"
    )
    assert json.loads(body) == {"routeKey": "$default", "rawPath": "/orders", "method": "OPTIONS"}, (
        f"the answer must be the function's body for the OPTIONS request, got {body[:300]!r}"
    )
    cors = {k: v for k, v in hdrs.items() if k.startswith("access-control-")}
    assert cors == {
        "access-control-allow-origin": _ORIGIN,
        "access-control-allow-methods": "GET,POST",
        "access-control-allow-headers": "content-type",
        "access-control-max-age": "300",
    }, f"API Gateway must add exactly the configured CORS headers to the function's answer, got {cors!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""http-proxy-integration-forwards-the-client-query-string."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-proxy-integration-forwards-the-client-query-string"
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
    """An HTTP API whose routes proxy to ``fn_arn``, on an auto-deployed $default stage."""
    agw = ctx.client("apigatewayv2")
    api_id = _create_http_api(ctx)
    integ = agw.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=fn_arn,
                                   IntegrationMethod="POST", PayloadFormatVersion=payload)
    for key in route_keys:
        agw.create_route(ApiId=api_id, RouteKey=key,
                         Target=f"integrations/{integ['IntegrationId']}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, **stage)
    return api_id


def _ssl_context(verify):
    """The TLS trust ctx.http_verify names: False -> unverified, a path -> that CA bundle."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _http(ctx, method, url, body=None, headers=None):
    """(status, lowercased headers, body text) of one request; redirects are followed."""
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read().decode()


def _poll_http(ctx, method, url, want, body=None, headers=None):
    """Repeat the request until it answers ``want`` (route and auto-deploy propagation).

    ``headers``, if callable, is invoked fresh on every attempt, so a SigV4 signature is never
    reused past its own request."""
    deadline = time.monotonic() + _CONVERGE_WAIT_S
    last = None
    while time.monotonic() < deadline:
        try:
            live_headers = headers() if callable(headers) else headers
            last = _http(ctx, method, url, body=body, headers=live_headers)
        except OSError as exc:  # connect warm-up; retried within the budget
            last = (None, {}, repr(exc))
        if last[0] == want:
            return last
        time.sleep(2)
    raise AssertionError(f"{method} {url} never answered {want}; last {last[0]!r}: {last[2][:300]!r}")


def _proxy_front(ctx, backend_api, uri_path, method, route_key):
    """A front HTTP API, authorized with AWS_IAM, whose route HTTP_PROXYs to ``backend_api``'s
    URL plus ``uri_path``."""
    agw = ctx.client("apigatewayv2")
    front = _create_http_api(ctx)
    integ = agw.create_integration(ApiId=front, IntegrationType="HTTP_PROXY", IntegrationMethod=method,
                                   IntegrationUri=ctx.api_url(backend_api, "$default") + uri_path,
                                   PayloadFormatVersion="1.0")
    agw.create_route(ApiId=front, RouteKey=route_key, Target=f"integrations/{integ['IntegrationId']}",
                     AuthorizationType="AWS_IAM")
    agw.create_stage(ApiId=front, StageName="$default", AutoDeploy=True)
    return front


def _sign_execute_api(ctx, method, url):
    """Authorization headers that sign ``method url`` for execute-api with the account's own credentials."""
    creds = ctx.client("apigatewayv2")._request_signer._credentials
    request = AWSRequest(method=method, url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(request)
    return dict(request.headers.items())


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An HTTP_PROXY integration passes the client's query string through to the backend
    unchanged, so the backend reads the same parameters the client sent."""
    fn = _create_lambda(ctx, _ECHO_CODE)
    backend = _lambda_api(ctx, fn["arn"], ["ANY /{proxy+}"])
    front = _proxy_front(ctx, backend, "/fixed", "GET", "GET /fixed")
    query = "color=red&size=9"
    url = f"{ctx.api_url(front, '$default')}/fixed?{query}"
    _, _, text = _poll_http(ctx, "GET", url, 200, headers=lambda: _sign_execute_api(ctx, "GET", url))
    event = json.loads(text)
    assert event.get("rawQueryString") == query, (
        f"the backend must receive the query string {query!r}, got {event.get('rawQueryString')!r}"
    )
    assert event.get("queryStringParameters") == {"color": "red", "size": "9"}, (
        f"the backend's parsed query must be color=red, size=9, got {event.get('queryStringParameters')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""lambda-authorizer-payload-1-0-event-joins-identity-sources-into-a-token."""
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

CHECK = "lambda-authorizer-payload-1-0-event-joins-identity-sources-into-a-token"
GROUP = "authorizer"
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
    """A payload 1.0 REQUEST authorizer receives its one identity source as a plain string,
    in both identitySource and authorizationToken, never as a list."""
    authorizer_code = """
import json
def lambda_handler(event, context):
    return {"principalId": "p", "policyDocument": {"Version": "2012-10-17", "Statement": [
        {"Action": "execute-api:Invoke", "Effect": "Allow", "Resource": event["methodArn"]}]},
        "context": {"ev": json.dumps(event)}}
"""
    agw = ctx.client("apigatewayv2")
    auth_fn = _create_lambda(ctx, authorizer_code)
    echo_fn = _create_lambda(ctx, _ECHO_CODE)
    api_id = _create_http_api(ctx)
    integ = agw.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=echo_fn["arn"],
                                   IntegrationMethod="POST", PayloadFormatVersion="2.0")
    authorizer_id = agw.create_authorizer(
        ApiId=api_id, AuthorizerType="REQUEST", Name="payload-one", AuthorizerPayloadFormatVersion="1.0",
        AuthorizerResultTtlInSeconds=0, IdentitySource=["$request.header.X-User"],
        AuthorizerUri=f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{auth_fn['arn']}/invocations",
    )["AuthorizerId"]
    agw.create_route(ApiId=api_id, RouteKey="GET /s", Target=f"integrations/{integ['IntegrationId']}",
                     AuthorizationType="CUSTOM", AuthorizerId=authorizer_id)
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    _, _, text = _poll_http(ctx, "GET", f"{ctx.api_url(api_id, '$default')}/s", 200,
                            headers={"X-User": "user1"})
    seen = json.loads(json.loads(text)["requestContext"]["authorizer"]["lambda"]["ev"])
    assert (seen.get("version"), seen.get("type")) == ("1.0", "REQUEST"), f"authorizer event: {seen!r}"
    assert seen.get("identitySource") == "user1", (
        f"identitySource must be the plain string 'user1', got {seen.get('identitySource')!r}"
    )
    assert seen.get("authorizationToken") == "user1", (
        f"authorizationToken must be 'user1', got {seen.get('authorizationToken')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

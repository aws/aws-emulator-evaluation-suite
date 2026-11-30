"""http-api-access-log-resolves-lambda-authorizer-context-keys."""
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

CHECK = "http-api-access-log-resolves-lambda-authorizer-context-keys"
GROUP = "observability"
SERVICES = ['apigatewayv2', 'logs']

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


def _log_group(ctx):
    """A log group for access logs and its ARN."""
    logs = ctx.client("logs")
    group = f"/sim2real/behav/{ctx.unique_name('access-')}"
    logs.create_log_group(logGroupName=group, tags=TAGS)
    ctx.on_cleanup(_tolerant(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    return group, f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"


def _access_record(ctx, group, marker):
    """The one JSON access-log record whose ``marker`` field is ``marker``, polled for."""
    logs = ctx.client("logs")
    deadline = time.monotonic() + _CONVERGE_WAIT_S
    while time.monotonic() < deadline:
        found = []
        for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group):
            for event in page.get("events", []):
                try:
                    record = json.loads(event["message"])
                except ValueError:
                    continue
                if record.get("marker") == marker:
                    found.append(record)
        if found:
            assert len(found) == 1, f"expected one access-log record for {marker!r}, got {found!r}"
            return found[0]
        time.sleep(3)
    raise AssertionError(f"no access-log record with marker {marker!r} within {_CONVERGE_WAIT_S}s")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:metrics", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$context.authorizer.<key> in an access-log format resolves to the value the Lambda
    authorizer returned in its context for that request."""
    authorizer_code = """
def lambda_handler(event, context):
    return {"isAuthorized": True, "context": {"tenant": "t1", "n": 7}}
"""
    agw = ctx.client("apigatewayv2")
    marker = ctx.unique_name("alog-")
    auth_fn = _create_lambda(ctx, authorizer_code)
    echo_fn = _create_lambda(ctx, _ECHO_CODE)
    group, group_arn = _log_group(ctx)
    api_id = _create_http_api(ctx)
    integ = agw.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=echo_fn["arn"],
                                   IntegrationMethod="POST", PayloadFormatVersion="2.0")
    authorizer_id = agw.create_authorizer(
        ApiId=api_id, AuthorizerType="REQUEST", Name="ctx-keys", AuthorizerPayloadFormatVersion="2.0",
        EnableSimpleResponses=True, AuthorizerResultTtlInSeconds=0, IdentitySource=["$request.header.Authorization"],
        AuthorizerUri=f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{auth_fn['arn']}/invocations",
    )["AuthorizerId"]
    agw.create_route(ApiId=api_id, RouteKey="GET /s", Target=f"integrations/{integ['IntegrationId']}",
                     AuthorizationType="CUSTOM", AuthorizerId=authorizer_id)
    log_format = json.dumps({"marker": marker, "requestId": "$context.requestId",
                             "tenant": "$context.authorizer.tenant", "n": "$context.authorizer.n"})
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True,
                     AccessLogSettings={"DestinationArn": group_arn, "Format": log_format})
    _, _, text = _poll_http(ctx, "GET", f"{ctx.api_url(api_id, '$default')}/s", 200,
                            headers={"Authorization": "token"})
    seen = json.loads(text)["requestContext"]
    assert seen.get("authorizer", {}).get("lambda") == {"tenant": "t1", "n": 7}, (
        f"the integration must see the authorizer context, got {seen.get('authorizer')!r}"
    )
    record = _access_record(ctx, group, marker)
    assert record.get("requestId") == seen.get("requestId"), f"record for another request: {record!r}"
    assert (record.get("tenant"), record.get("n")) == ("t1", "7"), (
        f"$context.authorizer.tenant/n must be 't1'/'7', got {(record.get('tenant'), record.get('n'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

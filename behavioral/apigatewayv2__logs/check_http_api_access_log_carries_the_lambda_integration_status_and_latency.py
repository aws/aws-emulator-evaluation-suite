"""http-api-access-log-carries-the-lambda-integration-status-and-latency."""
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

CHECK = "http-api-access-log-carries-the-lambda-integration-status-and-latency"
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
    """A served Lambda proxy request's access-log record carries the integration status Lambda
    returned, the integration latency in milliseconds and Lambda's request id."""
    marker = ctx.unique_name("alog-")
    fn = _create_lambda(ctx, _ECHO_CODE)
    group, group_arn = _log_group(ctx)
    log_format = json.dumps({"marker": marker, "requestId": "$context.requestId", "status": "$context.status",
                             "integrationStatus": "$context.integrationStatus", "integrationLatency": "$context.integrationLatency", "integrationRequestId": "$context.integration.requestId"})
    api_id = _lambda_api(ctx, fn["arn"], ["GET /ok/{id}"],
                         AccessLogSettings={"DestinationArn": group_arn, "Format": log_format})
    _, _, text = _poll_http(ctx, "GET", f"{ctx.api_url(api_id, '$default')}/ok/7", 200)
    request_id = json.loads(text)["requestContext"]["requestId"]
    record = _access_record(ctx, group, marker)
    assert (record.get("requestId"), record.get("status")) == (request_id, "200"), (
        f"the record must be this request's 200, got {record!r}"
    )
    assert record.get("integrationStatus") == "200", (
        f"$context.integrationStatus must be Lambda's 200, got {record.get('integrationStatus')!r}"
    )
    assert str(record.get("integrationLatency")).isdigit(), (
        f"$context.integrationLatency must be a millisecond count, got {record.get('integrationLatency')!r}"
    )
    assert record.get("integrationRequestId") not in (None, "", "-"), (
        f"$context.integration.requestId must be Lambda's request id, got {record.get('integrationRequestId')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

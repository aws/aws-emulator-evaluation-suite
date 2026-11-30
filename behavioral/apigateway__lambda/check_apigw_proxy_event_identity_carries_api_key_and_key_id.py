"""apigw-proxy-event-identity-carries-api-key-and-key-id."""
from __future__ import annotations

import http.client
import json
import ssl
import textwrap
import time
import urllib.parse
import zipfile
from io import BytesIO

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apigw-proxy-event-identity-carries-api-key-and-key-id"
GROUP = "data-format"
SERVICES = ['apigateway', 'lambda']


def _c(fn, **kw):
    """Call an apigateway op, retrying only its per-account mutation throttle."""
    for attempt in range(10):
        try:
            return fn(**kw)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "TooManyRequestsException" or attempt == 9:
                raise
            time.sleep(min(4.0, 0.3 * (2 ** attempt)))
    raise RuntimeError("unreachable")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises, except the named not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rest_api(ctx, **extra):
    """A REST API registered for teardown; returns (api_id, root_resource_id)."""
    ag = ctx.client("apigateway")
    api_id = _c(ag.create_rest_api, name=ctx.unique_name("sim2real-behav-apigw-"),
                tags={"sim2real": CHECK}, **extra)["id"]
    ctx.on_cleanup(_teardown(lambda: _c(ag.delete_rest_api, restApiId=api_id), "NotFoundException"))
    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    return api_id, root_id


def _deploy(ctx, api_id, stage, **kw):
    """A deployment into a new stage, the stage registered for teardown; returns the deployment id."""
    ag = ctx.client("apigateway")
    dep = _c(ag.create_deployment, restApiId=api_id, stageName=stage, **kw)["id"]
    ctx.on_cleanup(_teardown(lambda: _c(ag.delete_stage, restApiId=api_id, stageName=stage),
                             "NotFoundException"))
    return dep


def _ssl_context(verify):
    """An SSLContext honouring ``ctx.http_verify``: True, False, or a CA bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _request(ctx, method, url, headers=None, body=None):
    """One raw HTTP request; returns (status, lowercased headers, body bytes). 4xx/5xx are results."""
    u = urllib.parse.urlsplit(url)
    conn_cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    kw = {"context": _ssl_context(ctx.http_verify)} if u.scheme == "https" else {}
    conn = conn_cls(u.netloc, timeout=25, **kw)
    try:
        conn.request(method, u.path + (f"?{u.query}" if u.query else ""), body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
    finally:
        conn.close()


def _poll(probe, predicate, description, timeout_s=150.0, interval_s=3.0):
    """Poll probe() until predicate holds (stage/permission propagation); raise on the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        try:
            last = probe()
        except OSError as exc:
            last = ("connection error", repr(exc))
        else:
            if predicate(last):
                return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description}: not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _stage_url(ctx, api_id, stage, path):
    return f"{ctx.rest_api_url(api_id, stage)}/{path.lstrip('/')}"


def _delete_role(iam, role_name):
    for pname in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
        iam.delete_role_policy(RoleName=role_name, PolicyName=pname)
    for p in iam.list_attached_role_policies(RoleName=role_name).get("AttachedPolicies", []):
        iam.detach_role_policy(RoleName=role_name, PolicyArn=p["PolicyArn"])
    iam.delete_role(RoleName=role_name)


def _reap_log_group(logs, name, reads=3, interval_s=5.0, budget_s=180.0):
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
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _create_lambda(ctx, handler_code):
    """A python3.12 function invocable by API Gateway; role, function and log group torn down."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role_name = ctx.unique_name("sim2real-behav-role-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {
        "Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Path="/sim2real/", Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role_name))
    iam.put_role_policy(RoleName=role_name, PolicyName="logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": [
            "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": "arn:aws:logs:*:*:*"}]}))
    name = ctx.unique_name("sim2real-behav-fn-")
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", textwrap.dedent(handler_code))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    deadline = time.monotonic() + 90
    while True:
        try:
            arn = lam.create_function(FunctionName=name, Runtime="python3.12", Role=role_arn,
                                      Handler="lambda_function.lambda_handler",
                                      Code={"ZipFile": buf.getvalue()}, Timeout=15, MemorySize=128,
                                      Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            if (exc.response.get("Error", {}).get("Code") != "InvalidParameterValueException"
                    or time.monotonic() >= deadline):
                raise
            time.sleep(3)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 45})
    return name, arn


def _allow_apigw(ctx, fn_name, api_id):
    ctx.client("lambda").add_permission(
        FunctionName=fn_name, StatementId="apigw-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*")


def _lambda_uri(ctx, fn_arn):
    return f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"


def _proxy_method(ctx, api_id, resource_id, fn_arn, **method_kw):
    """A GET method whose AWS_PROXY integration invokes fn_arn."""
    ag = ctx.client("apigateway")
    _c(ag.put_method, restApiId=api_id, resourceId=resource_id, httpMethod="GET",
       authorizationType=method_kw.pop("authorizationType", "NONE"), **method_kw)
    _c(ag.put_integration, restApiId=api_id, resourceId=resource_id, httpMethod="GET",
       type="AWS_PROXY", integrationHttpMethod="POST", uri=_lambda_uri(ctx, fn_arn))


_ECHO = """
import json


def lambda_handler(event, context):
    return {"statusCode": 200, "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"event": event})}
"""

_ALLOW = """
def lambda_handler(event, context):
    return {"principalId": "user-1", "context": {"tier": "gold"},
            "policyDocument": {"Version": "2012-10-17", "Statement": [{
                "Action": "execute-api:Invoke", "Effect": "Allow", "Resource": event["methodArn"]}]}}
"""


def _api_key_for_stage(ctx, api_id, stage):
    """An enabled API key in a usage plan covering api_id/stage; returns (key_id, key_value)."""
    ag = ctx.client("apigateway")
    key = _c(ag.create_api_key, name=ctx.unique_name("sim2real-behav-key-"), enabled=True,
             tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: _c(ag.delete_api_key, apiKey=key["id"]), "NotFoundException"))
    plan = _c(ag.create_usage_plan, name=ctx.unique_name("sim2real-behav-plan-"),
              apiStages=[{"apiId": api_id, "stage": stage}], tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: _c(ag.delete_usage_plan, usagePlanId=plan["id"]), "NotFoundException"))
    ctx.on_cleanup(_teardown(lambda: _c(ag.update_usage_plan, usagePlanId=plan["id"], patchOperations=[
        {"op": "remove", "path": "/apiStages", "value": f"{api_id}:{stage}"}]), "NotFoundException"))
    _c(ag.create_usage_plan_key, usagePlanId=plan["id"], keyId=key["id"], keyType="API_KEY")
    return key["id"], key["value"]


def _invoke_policy(ctx) -> str:
    """A resource policy admitting execute-api:Invoke only from the runner's own egress."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": "execute-api:Invoke",
            "Resource": "execute-api:/*",
            "Condition": {"IpAddress": {"aws:SourceIp": ctx.ingress_cidrs()}},
        }],
    })


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """For a key-required AWS_PROXY method, the event's requestContext.identity carries the
    caller's API key value as apiKey and the key's id as apiKeyId."""
    fn_name, fn_arn = _create_lambda(ctx, _ECHO)
    api_id, root = _rest_api(ctx, endpointConfiguration={"types": ["REGIONAL"]}, policy=_invoke_policy(ctx))
    _proxy_method(ctx, api_id, root, fn_arn, apiKeyRequired=True)
    _allow_apigw(ctx, fn_name, api_id)
    _deploy(ctx, api_id, "live")
    key_id, key_value = _api_key_for_stage(ctx, api_id, "live")
    url = _stage_url(ctx, api_id, "live", "/")
    status, _, body = _poll(lambda: _request(ctx, "GET", url, {"x-api-key": key_value}),
                            lambda r: r[0] == 200, f"GET {url} with the key")
    identity = json.loads(body)["event"]["requestContext"].get("identity") or {}
    assert identity.get("apiKey") == key_value, f"identity.apiKey was {identity.get('apiKey')!r}; identity {identity!r}"
    assert identity.get("apiKeyId") == key_id, f"identity.apiKeyId was {identity.get('apiKeyId')!r}, expected {key_id!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

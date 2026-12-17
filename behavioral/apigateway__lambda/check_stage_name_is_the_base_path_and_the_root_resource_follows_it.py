"""stage-name-is-the-base-path-and-the-root-resource-follows-it."""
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
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stage-name-is-the-base-path-and-the-root-resource-follows-it"
GROUP = "stage-routing"
SERVICES = ["apigateway", "lambda"]

_LABEL = {"sim2real": CHECK}
_SOURCE = """
import json

def handler(event, context):
    rc = event.get("requestContext") or {}
    seen = {"resource": event.get("resource"), "path": event.get("path"),
            "stage": rc.get("stage"), "requestPath": rc.get("path")}
    return {"statusCode": 200, "headers": {"Content-Type": "application/json"},
            "body": json.dumps(seen)}
"""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """The stage name is the first path segment after the API host and the root resource follows
    it: each stage of one deployment routes /<stage>/ to the root method and /<stage>/leaf to /leaf.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/getting-started-lambda-non-proxy-integration.html
    """
    ag = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    fn_name, fn_arn = _python_function(ctx, lam, _lambda_role(ctx, iam), _SOURCE)
    partition = fn_arn.split(":")[1]
    invoke_uri = (f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                  f"{fn_arn}/invocations")

    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-xsvc-basepath-"),
                                endpointConfiguration={"types": ["REGIONAL"]}, tags=_LABEL)["id"]
    ctx.on_cleanup(lambda a=api_id: _remove_api(ag, a))
    root = next(r["id"] for r in _all_resources(ag, api_id) if r["path"] == "/")
    leaf = ag.create_resource(restApiId=api_id, parentId=root, pathPart="leaf")["id"]
    for res in (root, leaf):
        ag.put_method(restApiId=api_id, resourceId=res, httpMethod="GET",
                      authorizationType="AWS_IAM")
        ag.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="AWS_PROXY",
                           integrationHttpMethod="POST", uri=invoke_uri)
    lam.add_permission(FunctionName=fn_name, StatementId="gateway-any-path",
                       Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:"
                                 f"{api_id}/*/GET/*")
    deployment = ag.create_deployment(restApiId=api_id, stageName="alpha")["id"]
    ag.create_stage(restApiId=api_id, stageName="beta", deploymentId=deployment)

    alpha = ctx.api_url(api_id, "alpha").rstrip("/")
    beta = ctx.api_url(api_id, "beta").rstrip("/")
    served = {}
    for label, url in (("alpha root", f"{alpha}/"), ("beta root", f"{beta}/"),
                       ("alpha leaf", f"{alpha}/leaf"), ("beta leaf", f"{beta}/leaf")):
        status, _, raw = _await(ctx, lambda u=url: _sigv4_call(ctx, "GET", u),
                                lambda r: r[0] == 200)
        served[label] = json.loads(raw)
    expected = {
        "alpha root": {"resource": "/", "path": "/", "stage": "alpha", "requestPath": "/alpha/"},
        "beta root": {"resource": "/", "path": "/", "stage": "beta", "requestPath": "/beta/"},
        "alpha leaf": {"resource": "/leaf", "path": "/leaf", "stage": "alpha",
                       "requestPath": "/alpha/leaf"},
        "beta leaf": {"resource": "/leaf", "path": "/leaf", "stage": "beta",
                      "requestPath": "/beta/leaf"},
    }
    assert served == expected, f"the stages routed requests as {served!r}, expected {expected!r}"

    # A second stage name below the first is a resource path the API does not define.
    nested = _sigv4_call(ctx, "GET", f"{alpha}/beta/leaf")
    assert (nested[0], json.loads(nested[2])) == (
        404, {"message": "No method found matching route beta/leaf for http method GET."}), (
        f"GET /alpha/beta/leaf answered {nested[0]} {nested[2][:300]!r}")

    # A first segment naming no stage of the API reaches no method either.
    stray = _sigv4_call(ctx, "GET", f"{ctx.api_url(api_id, 'gamma').rstrip('/')}/leaf")
    assert (stray[0], json.loads(stray[2])) == (403, {"message": "Forbidden"}), (
        f"GET /gamma/leaf answered {stray[0]} {stray[2][:300]!r}")


def _quiet(undo, *absent: str):
    """A teardown step: only the resource's own not-found codes mean it is already gone."""
    def step() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise
    return step


def _limit(ctx, cap_s: float) -> float:
    """A wait's bound: ``cap_s`` or what the runner has left less a margin, whichever is less."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _lambda_role(ctx, iam) -> str:
    """An execution role Lambda may assume, with no permissions: the function writes no logs."""
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_quiet(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _python_function(ctx, lam, role_arn: str, source: str) -> tuple[str, str]:
    """A python3.13 function from ``source``; returns (name, ARN) once it is Active."""
    name = ctx.unique_name("sim2real-xsvc-fn-")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", source)
    for attempt in range(10):
        try:
            arn = lam.create_function(FunctionName=name, Runtime="python3.13", Role=role_arn,
                                      Handler="main.handler", Code={"ZipFile": archive.getvalue()},
                                      Timeout=15, MemorySize=256, Tags=_LABEL)["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda cannot assume a role IAM has not finished propagating.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 20.0))
    ctx.on_cleanup(_quiet(lambda: lam.delete_function(FunctionName=name),
                          "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _remove_api(ag, api_id: str) -> None:
    """Delete the REST API; DeleteRestApi is rate limited per account, so that refusal waits."""
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(min(4.0 * 2 ** attempt, 30.0))


def _all_resources(ag, api_id: str) -> list:
    pages = ag.get_paginator("get_resources").paginate(restApiId=api_id)
    return [item for page in pages for item in page["items"]]


def _tls(ctx) -> ssl.SSLContext:
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _sigv4_call(ctx, method: str, url: str, body: bytes | None = None,
                content_type: str | None = None) -> tuple:
    """One execute-api request signed with the run's keys; (status, headers, body bytes)."""
    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "no signing keys are available for the execute-api request"
    headers = {"Content-Type": content_type} if content_type else {}
    signed = AWSRequest(method=method, url=url, data=body or b"", headers=headers)
    SigV4Auth(Credentials(key, secret, env.get("AWS_SESSION_TOKEN")), "execute-api",
              ctx.region).add_auth(signed)
    request = urllib.request.Request(url, data=body, method=method,
                                     headers=dict(signed.headers.items()))
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()


def _await(ctx, probe, ready, cap_s: float = 150.0):
    """Repeat ``probe`` until ``ready`` holds of its answer: a new stage and grant land late."""
    deadline = time.monotonic() + _limit(ctx, cap_s)
    while True:
        got = probe()
        if ready(got):
            return got
        if time.monotonic() >= deadline:
            raise AssertionError(f"the stage never reached the expected answer; last {got!r}")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

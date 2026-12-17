"""aws-proxy-integration-naming-a-non-invoke-lambda-action-rejected."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import uuid
import zipfile

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aws-proxy-integration-naming-a-non-invoke-lambda-action-rejected"
GROUP = "integration-uri"
SERVICES = ["apigateway", "lambda"]

_LABEL = {"sim2real": CHECK}
_STAGE = "live"
_SOURCE = """
import json

def handler(event, context):
    query = event.get("queryStringParameters") or {}
    return {"statusCode": 200, "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"echo": query.get("nonce", ""), "resource": event.get("resource")})}
"""


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, yet it returned {answer!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """AWS_PROXY applies only to Lambda's function-invoking action: PutIntegration refuses it on
    the function-configuration action and stores nothing, while the invocations URI is served.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_PutIntegration.html
    """
    ag = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    fn_name, fn_arn = _python_function(ctx, lam, _lambda_role(ctx, iam), _SOURCE)
    partition = fn_arn.split(":")[1]
    invoke_uri = (f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                  f"{fn_arn}/invocations")
    config_uri = (f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                  f"{fn_arn}/configuration")

    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-xsvc-proxyuri-"),
                                endpointConfiguration={"types": ["REGIONAL"]}, tags=_LABEL)["id"]
    ctx.on_cleanup(lambda a=api_id: _remove_api(ag, a))
    root = next(r["id"] for r in _all_resources(ag, api_id) if r["path"] == "/")
    res = ag.create_resource(restApiId=api_id, parentId=root, pathPart="target")["id"]
    ag.put_method(restApiId=api_id, resourceId=res, httpMethod="GET", authorizationType="AWS_IAM")

    code, message = _refusal(lambda: ag.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="GET", type="AWS_PROXY",
        integrationHttpMethod="GET", uri=config_uri))
    assert (code, message) == ("BadRequestException", "Integrations of type 'AWS_PROXY' currently "
                               "only supports Lambda function and Firehose stream invocations."), (
        f"AWS_PROXY on the function-configuration action answered {code!r}: {message!r}")

    absent = _refusal(lambda: ag.get_integration(restApiId=api_id, resourceId=res,
                                                 httpMethod="GET"))
    assert absent == ("NotFoundException", "Invalid Integration identifier specified"), (
        f"after the refused PutIntegration the method's integration read back as {absent!r}")

    # The legal neighbour: the same method and type, naming the function-invoking action.
    ag.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="AWS_PROXY",
                       integrationHttpMethod="POST", uri=invoke_uri)
    stored = ag.get_integration(restApiId=api_id, resourceId=res, httpMethod="GET")
    assert (stored["type"], stored["uri"]) == ("AWS_PROXY", invoke_uri), (
        f"the AWS_PROXY invocations integration read back as "
        f"{(stored.get('type'), stored.get('uri'))!r}")

    lam.add_permission(FunctionName=fn_name, StatementId="gateway-target",
                       Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:"
                                 f"{api_id}/*/GET/target")
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)

    nonce = uuid.uuid4().hex
    url = f"{ctx.api_url(api_id, _STAGE).rstrip('/')}/target?nonce={nonce}"
    status, _, raw = _await(ctx, lambda: _sigv4_call(ctx, "GET", url), lambda r: r[0] == 200)
    reply = json.loads(raw)
    assert reply == {"echo": nonce, "resource": "/target"}, (
        f"the AWS_PROXY invocations integration returned {status} {raw[:300]!r}")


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

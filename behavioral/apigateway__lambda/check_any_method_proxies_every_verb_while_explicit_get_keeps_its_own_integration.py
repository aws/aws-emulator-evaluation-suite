"""any-method-proxies-every-verb-while-explicit-get-keeps-its-own-integration."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "any-method-proxies-every-verb-while-explicit-get-keeps-its-own-integration"
GROUP = "method-routing"
SERVICES = ["apigateway", "lambda"]

_ASSUME_BY_LAMBDA = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_LOG_WRITE_POLICY = "log-write"


def _log_write_policy(ctx, role_arn: str) -> str:
    """The log writes a Lambda function makes, in the check's own account and Region."""
    partition = role_arn.split(":")[1]
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:*",
        }],
    })

# The function reports which verb and which resource template API Gateway handed it.
_ECHO_SOURCE = """
import json


def handler(event, context):
    seen = {"verb": event["httpMethod"], "template": event["resource"], "body": event.get("body")}
    return {"statusCode": 200, "headers": {"Content-Type": "application/json"},
            "body": json.dumps(seen)}
"""

_MOCK_GET_BODY = {"servedBy": "explicit-get-mock"}
_PROXIED_VERBS = ("POST", "PUT", "PATCH", "DELETE")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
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


def _zipped(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _function_role(ctx, iam) -> str:
    """An execution role the function alone uses; its policy and the role go after the function."""
    name = ctx.unique_name("sim2real-anyverb-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_ASSUME_BY_LAMBDA,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop_role() -> None:
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_LOG_WRITE_POLICY),
                  "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(drop_role)
    iam.put_role_policy(RoleName=name, PolicyName=_LOG_WRITE_POLICY,
                        PolicyDocument=_log_write_policy(ctx, arn))
    return arn


def _create_function(ctx, lam, name: str, role_arn: str) -> str:
    # A new role is not assumable by Lambda at once; the create is refused until it is.
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zipped(_ECHO_SOURCE)}, Timeout=15, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _delete_rest_api(ag, api_id: str) -> None:
    # DeleteRestApi is rate limited per account; back off and stop after a bounded count.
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
            time.sleep(min(2 ** attempt * 2, 30))


def _signed_call(ctx, method: str, url: str, body: str | None = None):
    """One SigV4-signed request to the stage; returns (status, body text)."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = AWSRequest(method=method, url=url, data=body or "", headers=headers)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.request(method, url, data=body, headers=dict(req.headers.items()),
                            timeout=30, verify=ctx.http_verify, allow_redirects=False)
    return resp.status_code, resp.text


def _until_status(ctx, method: str, url: str, want: int, body: str | None = None):
    """Repeat a signed call until it answers ``want``; a new stage takes a moment to serve."""
    deadline = time.monotonic() + 120
    while True:
        status, text = _signed_call(ctx, method, url, body)
        if status == want:
            return text
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{method} {url} never answered {want} within 120s; last {status}: {text[:300]!r}")
        time.sleep(3)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An ANY method hands every verb it catches to its proxy function, which sees the real verb,
    while a GET method declared on the same resource keeps serving its own integration.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/set-up-lambda-proxy-integrations.html
    """
    ag = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _function_role(ctx, iam)
    fn = ctx.unique_name("sim2real-anyverb-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _create_function(ctx, lam, fn, role_arn)

    api = ag.create_rest_api(
        name=ctx.unique_name("sim2real-anyverb-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = api["id"]
    ctx.on_cleanup(lambda: _delete_rest_api(ag, api_id))
    res_id = ag.create_resource(
        restApiId=api_id, parentId=api["rootResourceId"], pathPart="orders")["id"]

    ag.put_method(restApiId=api_id, resourceId=res_id, httpMethod="ANY",
                  authorizationType="AWS_IAM")
    ag.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="ANY", type="AWS_PROXY",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations",
    )

    ag.put_method(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                  authorizationType="AWS_IAM")
    ag.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    ag.put_method_response(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                           statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": json.dumps(_MOCK_GET_BODY)},
    )

    lam.add_permission(
        FunctionName=fn, StatementId="apigateway-any-orders", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/*/orders",
    )
    ag.create_deployment(restApiId=api_id, stageName="live")
    url = f"{ctx.rest_api_url(api_id, 'live')}/orders"

    for verb in _PROXIED_VERBS:
        payload = json.dumps({"sentAs": verb})
        text = _until_status(ctx, verb, url, 200, body=payload)
        seen = json.loads(text)
        assert seen["verb"] == verb, (
            f"the ANY method's function saw verb {seen['verb']!r} for a {verb} request")
        assert seen["template"] == "/orders", (
            f"the {verb} request reached the function under resource {seen['template']!r}, "
            f"expected '/orders'")
        assert seen["body"] == payload, (
            f"the {verb} request body reached the function as {seen['body']!r}, expected {payload!r}")

    got = json.loads(_until_status(ctx, "GET", url, 200))
    assert got == _MOCK_GET_BODY, (
        f"GET on a resource with both GET and ANY must use the GET method's mock integration; "
        f"the body was {got!r}")

    declared = ag.get_resource(restApiId=api_id, resourceId=res_id)["resourceMethods"]
    assert sorted(declared) == ["ANY", "GET"], (
        f"the resource declares methods {sorted(declared)!r}, expected ['ANY', 'GET']")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

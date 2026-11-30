"""custom-lambda-integration-returns-the-function-result-serialized-as-json."""
from __future__ import annotations

import io
import json
import re
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-lambda-integration-returns-the-function-result-serialized-as-json"
GROUP = "data-format"
SERVICES = ["apigateway", "lambda"]

_STAGE = "v1"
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
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_SOURCE = '''
def handler(event, context):
    if event.get("form") == "text":
        return "plain words"
    return {"verb": event.get("verb"), "form": event.get("form"),
            "values": [7, 2.5, True, None], "nested": {"depth": 2},
            "requestId": context.aws_request_id}
'''
_TEMPLATE = '{"form": "$input.params(\'form\')", "verb": "$context.httpMethod"}'
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """Through a non-proxy Lambda integration with a passthrough response, the client receives the
    function's return value as the runtime serialized it to JSON: an object stays a JSON object
    with its types, and a returned string arrives as a quoted JSON string literal.
    """
    ag = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn_name = ctx.unique_name("sim2real-xsvc-json-")
    fn_arn = _function(ctx, lam, iam, logs, fn_name)

    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-xsvc-json-api-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))
    root = next(r["id"] for r in _resources(ag, api_id) if r["path"] == "/")
    res = ag.create_resource(restApiId=api_id, parentId=root, pathPart="result")["id"]
    ag.put_method(restApiId=api_id, resourceId=res, httpMethod="GET", authorizationType="AWS_IAM",
                  requestParameters={"method.request.querystring.form": False})
    ag.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="AWS",
                       integrationHttpMethod="POST",
                       uri=(f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                            f"{fn_arn}/invocations"),
                       passthroughBehavior="WHEN_NO_TEMPLATES",
                       requestTemplates={"application/json": _TEMPLATE})
    ag.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                                statusCode="200", selectionPattern="")
    lam.add_permission(FunctionName=fn_name, StatementId="apigw-invoke",
                       Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*")
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = f"{ctx.rest_api_url(api_id, _STAGE).rstrip('/')}/result"

    status, headers, text = _until_served(ctx, "GET", f"{base}?form=object", {},
                                          lambda s, _t: s == 200)
    assert status == 200, f"GET ?form=object answered {status}: {text[:300]!r}"
    assert headers.get("Content-Type") == "application/json", (
        f"the object result came back as Content-Type {headers.get('Content-Type')!r}"
    )
    body = json.loads(text)
    request_id = body.pop("requestId", None)
    want = {"verb": "GET", "form": "object", "values": [7, 2.5, True, None], "nested": {"depth": 2}}
    assert body == want, f"the serialized object read {body!r}, expected {want!r}"
    assert isinstance(request_id, str) and _UUID.match(request_id), (
        f"the invocation's request id came back as {request_id!r}, not a UUID"
    )

    status, _, text = _until_served(ctx, "GET", f"{base}?form=text", {}, lambda s, _t: s == 200)
    assert (status, text) == (200, '"plain words"'), (
        f"a returned string came back as {status} {text[:300]!r}, expected the JSON literal"
    )


def _teardown(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return go


def _reap_logs(logs, group: str, budget_s: float = 120.0) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    deadline, clean = time.monotonic() + budget_s, 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            clean = 0
            _teardown(lambda: logs.delete_log_group(logGroupName=group),
                      "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(4)


def _function(ctx, lam, iam, logs, name: str) -> str:
    """A python3.12 function from inline source under its own execution role; returns its ARN."""
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST,
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_LOG_WRITE_POLICY,
                        PolicyDocument=_log_write_policy(ctx, role))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=_LOG_WRITE_POLICY),
        "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_logs(logs, f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", _SOURCE)
    for attempt in range(10):
        try:
            arn = lam.create_function(FunctionName=name, Runtime="python3.12", Role=role,
                                      Handler="app.handler", Code={"ZipFile": buf.getvalue()},
                                      Timeout=10, Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 45})
    return arn


def _drop_api(ag, api_id: str) -> None:
    """DeleteRestApi is rate limited per account, so only that refusal is retried, with backoff."""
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
        time.sleep(min(5 * 2 ** attempt, 30))


def _resources(ag, api_id: str) -> list:
    pages = ag.get_paginator("get_resources").paginate(restApiId=api_id)
    return [r for page in pages for r in page["items"]]


def _signed(ctx, method: str, url: str, headers: dict) -> tuple:
    """One SigV4 (execute-api) request; returns (status, response headers, body text)."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    assert env.get("AWS_ACCESS_KEY_ID") and env.get("AWS_SECRET_ACCESS_KEY"), "no signing keys"
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    prepared = AWSRequest(method=method, url=url, headers=dict(headers))
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(prepared)
    req = urllib.request.Request(url, method=method, headers=dict(prepared.headers.items()))
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx)) as resp:
            return resp.status, resp.headers, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read().decode()


def _tls(ctx):
    import ssl

    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _until_served(ctx, method: str, url: str, headers: dict, accept, budget_s: float = 150.0):
    """Repeat the call until ``accept(status, body)`` holds: a new deployment and the invoke
    permission land asynchronously. Returns the last (status, headers, body)."""
    deadline = time.monotonic() + budget_s
    while True:
        status, resp_headers, text = _signed(ctx, method, url, headers)
        if accept(status, text) or time.monotonic() > deadline:
            return status, resp_headers, text
        time.sleep(3)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

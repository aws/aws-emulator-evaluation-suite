"""lambda-aws-integration-with-get-integration-method-rejected."""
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

CHECK = "lambda-aws-integration-with-get-integration-method-rejected"
GROUP = "lambda-invoke-method"
SERVICES = ["apigateway", "iam"]

_STAGE = "probe"
_TEMPLATE = '{"route": "$context.resourcePath"}'
_SOURCE = (
    "def handler(event, context):\n"
    "    return {'answeredFor': event.get('route')}\n"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _gone_api(apigw, api_id: str) -> None:
    """DeleteRestApi is paced per account; only its throttle is waited out, a bounded number of times."""
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))


def _gone_role(iam, role: str, policy: str | None) -> None:
    if policy:
        try:
            iam.delete_role_policy(RoleName=role, PolicyName=policy)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
    iam.delete_role(RoleName=role)


def _role(ctx, iam, label: str, principal: str, statements: list | None) -> str:
    """A role ``principal`` may assume, holding ``statements`` inline when given; returns its ARN."""
    name = ctx.unique_name(f"sim2real-xsvc-lpost-{label}-")[:64]
    policy = "inline" if statements else None
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _gone_role(iam, name, policy), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName=policy, PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
    return arn


def _function(ctx, lam, role_arn: str) -> str:
    """A python3.12 function from inline source; retried while its new role is not yet assumable."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("index.py", _SOURCE)
    name = ctx.unique_name("sim2real-xsvc-lpost-fn-")[:64]
    pause = 1.0
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": buf.getvalue()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _signed_get(ctx, url: str) -> tuple[int | None, bytes]:
    """One SigV4 (execute-api) GET: (status, body)."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    out = urllib.request.Request(url, headers=dict(req.headers.items()), method="GET")
    try:
        with urllib.request.urlopen(out, timeout=30, context=tls) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()
    except urllib.error.URLError as err:
        return None, repr(err).encode()


def _answers(ctx, url: str, want: dict) -> tuple[int | None, bytes]:
    """GET until the stage serves ``want``: a new stage's host and the integration role's grant
    land late, and a refused invoke meanwhile arrives under the 200 mapping."""
    deadline = time.monotonic() + min(120.0, max((ctx.time_left() or 900.0) - 90, 10))
    while True:
        status, body = _signed_get(ctx, url)
        if status == 200:
            try:
                if json.loads(body) == want:
                    return status, body
            except ValueError:
                pass
        if time.monotonic() > deadline:
            return status, body
        time.sleep(2)


def _route(apigw, api_id: str, parent: str, part: str, verb: str, uri: str, role_arn: str) -> None:
    res = apigw.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET",
                     authorizationType="AWS_IAM")
    apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="AWS",
                          integrationHttpMethod=verb, uri=uri, credentials=role_arn,
                          requestTemplates={"application/json": _TEMPLATE})
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                                   statusCode="200", selectionPattern="")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Lambda AWS integration invokes the function only with integration method POST: behind a GET
    integration method the stage answers 500, and patching that integration to POST serves the output.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-lambda.html
    """
    apigw, iam, lam = ctx.client("apigateway"), ctx.client("iam"), ctx.client("lambda")
    exec_arn = _role(ctx, iam, "exec", "lambda.amazonaws.com", None)
    fn_arn = _function(ctx, lam, exec_arn)
    partition = fn_arn.split(":")[1]
    invoke_arn = _role(ctx, iam, "invoke", "apigateway.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}])

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-lpost-api-"), description="sim2real lambda verb",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _gone_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    uri = (f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
           f"{fn_arn}/invocations")
    _route(apigw, api_id, root, "bypost", "POST", uri, invoke_arn)
    _route(apigw, api_id, root, "byget", "GET", uri, invoke_arn)
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE)

    status, body = _answers(ctx, f"{base}/bypost", {"answeredFor": "/bypost"})
    assert status == 200, f"GET /bypost answered {status!r}: {body[:300]!r}"
    assert json.loads(body) == {"answeredFor": "/bypost"}, f"/bypost returned {body[:300]!r}"

    status, body = _signed_get(ctx, f"{base}/byget")
    assert (status, body) == (500, b'{"message": "Internal server error"}'), (
        f"GET /byget behind a GET integration method answered {status!r}: {body[:300]!r}")

    byget = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"]
                 if r["path"] == "/byget")
    stored = apigw.get_integration(restApiId=api_id, resourceId=byget, httpMethod="GET")
    assert stored.get("httpMethod") == "GET", (
        f"the /byget integration reads method {stored.get('httpMethod')!r}, expected 'GET'")
    apigw.update_integration(restApiId=api_id, resourceId=byget, httpMethod="GET",
                             patchOperations=[{"op": "replace", "path": "/httpMethod",
                                               "value": "POST"}])
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    status, body = _answers(ctx, f"{base}/byget", {"answeredFor": "/byget"})
    assert status == 200, f"GET /byget after switching to POST answered {status!r}: {body[:300]!r}"
    assert json.loads(body) == {"answeredFor": "/byget"}, (
        f"/byget behind a POST integration method returned {body[:300]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

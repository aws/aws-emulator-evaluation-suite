"""test-invoke-reaches-iam-authorized-lambda-method-the-stage-rejects-unsigned."""
from __future__ import annotations

import hashlib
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

CHECK = "test-invoke-reaches-iam-authorized-lambda-method-the-stage-rejects-unsigned"
GROUP = "test-invoke"
SERVICES = ["apigateway", "lambda"]

_STAGE = "edge"
_HANDLER = (
    "import hashlib\n"
    "def handler(event, context):\n"
    "    nonce = event.get('nonce', '')\n"
    "    return {'nonce': nonce, 'digest': hashlib.sha256(nonce.encode()).hexdigest()}\n"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; anything but the resource's own not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _purge_api(apigw, api_id: str) -> None:
    """DeleteRestApi, backing off (bounded) while the account's delete rate refuses it."""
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
            time.sleep(min(2 * 2**attempt, 20))


def _digest(nonce: str) -> dict:
    return {"nonce": nonce, "digest": hashlib.sha256(nonce.encode()).hexdigest()}


def _get(ctx, url: str, *, sign: bool) -> tuple[int, str]:
    """(status, body) of one GET to the stage, SigV4-signed for execute-api when ``sign``."""
    headers: dict = {}
    if sign:
        env = ctx.subprocess_env()
        creds = Credentials(
            env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
        )
        req = AWSRequest(method="GET", url=url)
        SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
        headers = dict(req.headers)
    resp = requests.get(url, headers=headers, timeout=30, verify=ctx.http_verify)
    return resp.status_code, resp.text


def _create_function(lam, name: str, role_arn: str) -> str:
    """CreateFunction, retried (bounded) while the new role is not yet assumable by Lambda."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * 1.5**attempt, 10))
    return ""


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An AWS_IAM method on a Lambda integration refuses an unsigned stage request, while
    TestInvokeMethod, which bypasses the method's authorization, runs the function and answers.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/getting-started-lambda-non-proxy-integration.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/how-to-test-method.html
    """
    apigw = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-xsvc-tinv-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    # No policy: the function writes no logs and calls nothing.
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-tinv-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-tinv-api-"), tags={"sim2real": CHECK},
        endpointConfiguration={"types": ["REGIONAL"]},
    )["id"]
    ctx.on_cleanup(lambda: _purge_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="probe")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET",
                     authorizationType="AWS_IAM",
                     requestParameters={"method.request.querystring.nonce": True})
    apigw.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="GET", type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations",
        requestTemplates={"application/json": '{"nonce": "$input.params(\'nonce\')"}'},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                                   statusCode="200")
    lam.add_permission(
        FunctionName=fn, StatementId="apigw-probe", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/GET/probe",
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    probe = ctx.api_url(api_id, _STAGE) + "/probe"

    # Control: a signed request through the stage runs the function.
    signed = (0, "")
    for attempt in range(10):
        signed = _get(ctx, f"{probe}?nonce=signed-call", sign=True)
        if signed[0] == 200:
            break
        time.sleep(min(2 * 1.6**attempt, 15))
    assert signed[0] == 200, f"a signed stage request answered {signed!r}"
    assert json.loads(signed[1]) == _digest("signed-call"), f"signed answer {signed[1]!r}"

    # The same request unsigned is refused by the method's IAM authorization.
    status, body = _get(ctx, f"{probe}?nonce=unsigned-call", sign=False)
    assert (status, json.loads(body)) == (403, {"message": "Missing Authentication Token"}), (
        f"an unsigned stage request answered {status} {body[:300]!r}"
    )

    # TestInvokeMethod carries no signature at all, yet the integration runs.
    tried = apigw.test_invoke_method(
        restApiId=api_id, resourceId=res, httpMethod="GET",
        pathWithQueryString="/probe?nonce=test-call",
    )
    assert tried["status"] == 200, f"TestInvokeMethod answered {tried['status']}: {tried.get('body')!r}"
    assert json.loads(tried["body"]) == _digest("test-call"), (
        f"TestInvokeMethod did not return the function's own answer: {tried.get('body')!r}"
    )

    # The method stays IAM-authorized throughout: the test did not open it.
    method = apigw.get_method(restApiId=api_id, resourceId=res, httpMethod="GET")
    assert method["authorizationType"] == "AWS_IAM", (
        f"the method's authorization became {method['authorizationType']!r}"
    )
    status, body = _get(ctx, f"{probe}?nonce=unsigned-again", sign=False)
    assert (status, json.loads(body)) == (403, {"message": "Missing Authentication Token"}), (
        f"an unsigned request after the test invoke answered {status} {body[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""imported-openapi-lambda-integration-rejected-until-permission-granted."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "imported-openapi-lambda-integration-rejected-until-permission-granted"
GROUP = "lambda-permission"
SERVICES = ["apigateway", "lambda"]

_HANDLER = """
import json


def handler(event, context):
    body = {"function": context.function_name, "resource": event.get("resource")}
    return {"statusCode": 200, "headers": {"Content-Type": "application/json"},
            "body": json.dumps(body)}
"""

_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _throttled(call, **kw):
    """Run an API Gateway control call, backing off only on its per-account rate limit."""
    for attempt in range(8):
        try:
            return call(**kw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(10.0, 0.5 * 2 ** attempt))
    raise AssertionError("unreachable: the last attempt re-raises")


def _gone_ok(undo, *not_found):
    """A teardown that treats only ``not_found`` codes as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _drop_role(iam, role):
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _reap_log_group(logs, name, budget_s=150.0):
    """Delete ``name`` until three reads in a row miss it; a late log flush can recreate it."""
    deadline = time.monotonic() + budget_s
    misses = 0
    while True:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            misses = 0
            _gone_ok(lambda: logs.delete_log_group(logGroupName=name),
                     "ResourceNotFoundException")()
        else:
            misses += 1
            if misses == 3:
                return
        if time.monotonic() > deadline:
            raise AssertionError(f"log group {name} still present after {budget_s}s")
        time.sleep(5)


def _function(ctx, tag):
    """A python3.13 function under a logs-only role it owns; teardowns run function first."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-xsvc-fnrole-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
                               Tags=[{"Key": "sim2real", "Value": tag}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="write-logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]}]}))
    name = ctx.unique_name("sim2real-xsvc-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("app.py", _HANDLER)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": tag})["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(10.0, 1.5 * 2 ** attempt))
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=name),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _signed_get(ctx, url):
    """SigV4-sign a GET for execute-api with the run's credentials; (status, headers, text)."""
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    request = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(request)
    resp = requests.get(url, headers=dict(request.headers.items()), timeout=30,
                        verify=ctx.http_verify)
    return resp.status_code, {k.lower(): v for k, v in resp.headers.items()}, resp.text


def _settled_get(ctx, url, settled, what, budget_s=150.0):
    """Signed GETs until ``settled(status)``: a new stage's DNS and a grant propagate late."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            last = _signed_get(ctx, url)
        except requests.ConnectionError as exc:
            last = ("unreachable", {}, repr(exc))
        else:
            if settled(last[0]):
                return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget_s}s, last answer {last!r}")
        time.sleep(3)


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """An OpenAPI import whose method integrates a Lambda function adds no invoke permission to
    it: the imported, deployed method answers 500 until the function is granted to that API,
    after which the same signed call reaches the function.
    """
    ag, lam = ctx.client("apigateway"), ctx.client("lambda")
    fn_name, fn_arn = _function(ctx, CHECK)

    title = ctx.unique_name("sim2real-xsvc-oas-")
    definition = {
        "openapi": "3.0.1",
        "info": {"title": title, "version": "1.0"},
        "paths": {"/orders": {"get": {
            "x-amazon-apigateway-auth": {"type": "AWS_IAM"},
            "responses": {"200": {"description": "the function's answer"}},
            "x-amazon-apigateway-integration": {
                "type": "aws_proxy", "httpMethod": "POST",
                "uri": f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                       f"{fn_arn}/invocations"},
        }}},
    }
    imported = _throttled(ag.import_rest_api, body=json.dumps(definition).encode(),
                          parameters={"endpointConfigurationTypes": "REGIONAL"},
                          failOnWarnings=True)
    api_id = imported["id"]
    ctx.on_cleanup(_gone_ok(lambda: _throttled(ag.delete_rest_api, restApiId=api_id),
                            "NotFoundException"))
    ag.tag_resource(resourceArn=f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}",
                    tags={"sim2real": CHECK})
    assert imported["name"] == title, f"imported API name was {imported['name']!r}"
    assert imported["endpointConfiguration"]["types"] == ["REGIONAL"], (
        f"endpoint types were {imported['endpointConfiguration']['types']!r}")

    by_path = {r["path"]: r for r in ag.get_resources(restApiId=api_id)["items"]}
    assert sorted(by_path) == ["/", "/orders"], f"imported resources were {sorted(by_path)!r}"
    method = ag.get_method(restApiId=api_id, resourceId=by_path["/orders"]["id"],
                           httpMethod="GET")
    assert method["authorizationType"] == "AWS_IAM", (
        f"the imported method must require SigV4, got {method['authorizationType']!r}")
    assert method["methodIntegration"]["type"] == "AWS_PROXY", (
        f"imported integration type was {method['methodIntegration']['type']!r}")

    got = _refusal(lambda: lam.get_policy(FunctionName=fn_name))
    assert got == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"the import should leave the function without a policy, got {got!r}")

    deployment = _throttled(ag.create_deployment, restApiId=api_id)["id"]
    _throttled(ag.create_stage, restApiId=api_id, stageName="v1", deploymentId=deployment)
    ctx.on_cleanup(_gone_ok(lambda: _throttled(ag.delete_stage, restApiId=api_id,
                                               stageName="v1"), "NotFoundException"))
    url = f"{ctx.api_url(api_id, 'v1')}/orders"

    status, headers, text = _settled_get(ctx, url, lambda s: s in (200, 500),
                                         "the imported stage to answer the signed GET")
    assert status == 500, f"an ungranted function must not be invoked, got {status}: {text!r}"
    assert json.loads(text) == {"message": "Internal server error"}, f"body was {text!r}"
    assert headers.get("x-amzn-errortype") == "InternalServerErrorException", (
        f"x-amzn-errortype was {headers.get('x-amzn-errortype')!r}")

    lam.add_permission(FunctionName=fn_name, StatementId="imported-api-orders",
                       Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}"
                                 f"/*/GET/orders")
    status, _, text = _settled_get(ctx, url, lambda s: s == 200,
                                   "the granted function to serve the imported method")
    served = json.loads(text)
    assert served == {"function": fn_name, "resource": "/orders"}, (
        f"the function's own answer should come back through the stage, got {served!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

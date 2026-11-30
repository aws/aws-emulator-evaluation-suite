"""integration-role-policy-deleted-stage-call-rejected-until-restored."""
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

CHECK = "integration-role-policy-deleted-stage-call-rejected-until-restored"
GROUP = "lambda-permission"
SERVICES = ["apigateway", "lambda"]

_HANDLER = """
import json


def handler(event, context):
    body = {"function": context.function_name, "resource": event.get("resource")}
    return {"statusCode": 200, "headers": {"Content-Type": "application/json"},
            "body": json.dumps(body)}
"""

_INVOKE_POLICY = "invoke-backend"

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


def _integration_role(ctx, fn_arn):
    """A role API Gateway assumes, allowed exactly lambda:InvokeFunction on ``fn_arn``."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-apigwrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_role(iam, role), "NoSuchEntity"))
    policy = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}]})
    iam.put_role_policy(RoleName=role, PolicyName=_INVOKE_POLICY, PolicyDocument=policy)
    return role, arn, policy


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
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Lambda proxy integration that invokes through its credentials role stops serving once
    the role's invoke policy is deleted (500, the function itself still runs) and serves the
    same signed call again when the policy is put back.
    """
    ag, lam, iam = ctx.client("apigateway"), ctx.client("lambda"), ctx.client("iam")
    fn_name, fn_arn = _function(ctx, CHECK)
    role, role_arn, policy = _integration_role(ctx, fn_arn)

    api_id = _throttled(ag.create_rest_api, name=ctx.unique_name("sim2real-xsvc-api-"),
                        endpointConfiguration={"types": ["REGIONAL"]},
                        tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_gone_ok(lambda: _throttled(ag.delete_rest_api, restApiId=api_id),
                            "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    leaf = _throttled(ag.create_resource, restApiId=api_id, parentId=root, pathPart="status")["id"]
    _throttled(ag.put_method, restApiId=api_id, resourceId=leaf, httpMethod="GET",
               authorizationType="AWS_IAM")
    _throttled(ag.put_integration, restApiId=api_id, resourceId=leaf, httpMethod="GET",
               type="AWS_PROXY", integrationHttpMethod="POST", credentials=role_arn,
               uri=f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                   f"{fn_arn}/invocations")
    method = ag.get_method(restApiId=api_id, resourceId=leaf, httpMethod="GET")
    assert method["authorizationType"] == "AWS_IAM", (
        f"the method must require SigV4, got {method['authorizationType']!r}")
    assert method["methodIntegration"]["credentials"] == role_arn, (
        "the integration should read back the credentials role it was given")
    deployment = _throttled(ag.create_deployment, restApiId=api_id)["id"]
    _throttled(ag.create_stage, restApiId=api_id, stageName="prod", deploymentId=deployment)
    ctx.on_cleanup(_gone_ok(lambda: _throttled(ag.delete_stage, restApiId=api_id,
                                               stageName="prod"), "NotFoundException"))
    url = f"{ctx.api_url(api_id, 'prod')}/status"
    expected = {"function": fn_name, "resource": "/status"}

    # Positive control: the role alone authorizes the invoke; the function has no resource policy.
    _, _, text = _settled_get(ctx, url, lambda s: s == 200,
                              "the role-authorized integration to serve the signed GET")
    assert json.loads(text) == expected, f"control answer was {text!r}"
    got = _refusal(lambda: lam.get_policy(FunctionName=fn_name))
    assert got[0] == "ResourceNotFoundException", (
        f"the function should hold no resource policy, get_policy gave {got!r}")

    iam.delete_role_policy(RoleName=role, PolicyName=_INVOKE_POLICY)
    got = _refusal(lambda: iam.get_role_policy(RoleName=role, PolicyName=_INVOKE_POLICY))
    assert got == ("NoSuchEntity",
                   f"The role policy with name {_INVOKE_POLICY} cannot be found."), (
        f"the deleted policy should be gone, got {got!r}")

    # Deleting a role policy takes effect only once IAM has propagated the change.
    status, headers, text = _settled_get(ctx, url, lambda s: s != 200,
                                         "the integration to lose its invoke permission",
                                         budget_s=240.0)
    assert status == 500, f"expected 500 once the role cannot invoke, got {status}: {text!r}"
    assert json.loads(text) == {"message": "Internal server error"}, f"body was {text!r}"
    assert headers.get("x-amzn-errortype") == "InternalServerErrorException", (
        f"x-amzn-errortype was {headers.get('x-amzn-errortype')!r}")

    direct = lam.invoke(FunctionName=fn_name, Payload=json.dumps({"resource": "/status"}))
    answer = json.loads(direct["Payload"].read())
    assert "FunctionError" not in direct and json.loads(answer["body"]) == expected, (
        f"the function itself should still run when invoked directly, got {answer!r}")

    iam.put_role_policy(RoleName=role, PolicyName=_INVOKE_POLICY, PolicyDocument=policy)
    _, _, text = _settled_get(ctx, url, lambda s: s == 200,
                              "the restored role policy to let the same call through",
                              budget_s=240.0)
    assert json.loads(text) == expected, f"answer after restore was {text!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

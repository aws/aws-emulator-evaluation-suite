"""function-role-trusting-only-apigateway-rejected-until-lambda-trusted."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile
from urllib.parse import urlsplit

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-role-trusting-only-apigateway-rejected-until-lambda-trusted"
GROUP = "execution-role-trust"
SERVICES = ["apigateway", "lambda"]

_STAGE = "live"
_TAGS = {"sim2real": "function-role-trust"}
_NOT_ASSUMABLE = "The role defined for the function cannot be assumed by Lambda."

_HANDLER = """
import json
import boto3


def handler(event, context):
    who = boto3.client("sts").get_caller_identity()["Arn"]
    return {"statusCode": 200, "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"fn": context.function_name, "caller": who})}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _trust(*services: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": list(services)}, "Action": "sts:AssumeRole"}]})


def _make_role(ctx, iam, prefix: str, trust: str, inline: dict | None) -> tuple[str, str]:
    name = ctx.unique_name(prefix)
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]

    def _drop() -> None:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchEntity"))
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName="invoke", PolicyDocument=json.dumps(inline))
    return name, arn


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _function_args(name: str, role_arn: str) -> dict:
    return {"FunctionName": name, "Runtime": "python3.13", "Handler": "index.handler",
            "Role": role_arn, "Code": {"ZipFile": _zip()}, "Timeout": 15, "Tags": _TAGS}


def _drop_function(lam, name: str) -> None:
    """Delete the function and wait until it no longer resolves, so its role outlives it."""
    lam.delete_function(FunctionName=name)
    for _ in range(30):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function {name!r} still resolves after its delete")


def _create_function_retrying(lam, args: dict) -> str:
    """CreateFunction, retried only while a freshly trusted role is still propagating."""
    for attempt in range(10):
        try:
            return lam.create_function(**args)["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != ("InvalidParameterValueException",
                                                     _NOT_ASSUMABLE) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _ssl(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _signed_get(ctx, url: str) -> tuple[int, str]:
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="GET", url=url, headers={"Host": urlsplit(url).netloc})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    http_req = urllib.request.Request(url, headers=dict(req.headers.items()), method="GET")
    try:
        with urllib.request.urlopen(http_req, timeout=30, context=_ssl(ctx)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _get_until_ok(ctx, url: str) -> dict:
    """A signed GET retried while the stage and the integration role settle; raises on the bound."""
    last = None
    for attempt in range(12):
        status, body = _signed_get(ctx, url)
        if status == 200:
            return json.loads(body)
        last = (status, body[:300])
        time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError(f"GET {urlsplit(url).path} never answered 200; last {last!r}")


def _deploy(apigw, api_id: str) -> None:
    for attempt in range(6):
        try:
            apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _route(apigw, api_id: str, root: str, part: str, uri: str, role_arn: str) -> None:
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart=part)["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET",
                     authorizationType="AWS_IAM")
    apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="AWS_PROXY",
                          integrationHttpMethod="POST", uri=uri, credentials=role_arn)


def _delete_api(apigw, api_id: str) -> None:
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A role trusting only apigateway.amazonaws.com serves as a REST integration credential yet is
    refused as a function's execution role; once it also trusts lambda.amazonaws.com the same
    CreateFunction succeeds and the new function, reached through the stage, runs as that role.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-intro-execution-role.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    apigw = ctx.client("apigateway")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    prefix = ctx.unique_name("sim2real-xsvc-trust-")
    fn_scope = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{prefix}-*"

    exec_name, exec_arn = _make_role(ctx, iam, "sim2real-xsvc-exec-", _trust("lambda.amazonaws.com"),
                                     None)
    gw_name, gw_arn = _make_role(ctx, iam, "sim2real-xsvc-gwrole-",
                                 _trust("apigateway.amazonaws.com"),
                                 {"Version": "2012-10-17", "Statement": [{
                                     "Effect": "Allow", "Action": "lambda:InvokeFunction",
                                     "Resource": fn_scope}]})

    first = f"{prefix}-first"
    ctx.on_cleanup(_teardown(lambda: _drop_function(lam, first), "ResourceNotFoundException"))
    first_arn = _create_function_retrying(lam, _function_args(first, exec_arn))
    lam.get_waiter("function_active_v2").wait(FunctionName=first,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = apigw.create_rest_api(name=prefix, endpointConfiguration={"types": ["REGIONAL"]},
                                   tags=_TAGS)["id"]
    ctx.on_cleanup(_teardown(lambda: _delete_api(apigw, api_id), "NotFoundException"))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")

    def uri(fn_arn: str) -> str:
        return (f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                f"{fn_arn}/invocations")

    _route(apigw, api_id, root, "first", uri(first_arn), gw_arn)
    _deploy(apigw, api_id)
    base = ctx.api_url(api_id, _STAGE)

    served = _get_until_ok(ctx, f"{base}/first")
    assert served.get("fn") == first, f"the stage reached {served.get('fn')!r}, expected {first!r}"
    assert f":assumed-role/{exec_name}/{first}" in served.get("caller", ""), (
        f"the function ran as {served.get('caller')!r}, expected its own execution role's session")

    second = f"{prefix}-second"
    ctx.on_cleanup(_teardown(lambda: _drop_function(lam, second), "ResourceNotFoundException"))
    refused = _error(lambda: lam.create_function(**_function_args(second, gw_arn)))
    assert refused == ("InvalidParameterValueException", _NOT_ASSUMABLE), (
        f"a role not trusting lambda.amazonaws.com was answered {refused!r}")
    missing = _error(lambda: lam.get_function(FunctionName=second))
    second_arn_expected = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{second}"
    assert missing == ("ResourceNotFoundException", f"Function not found: {second_arn_expected}"), (
        f"after the refusal the function read back as {missing!r}")

    iam.update_assume_role_policy(RoleName=gw_name, PolicyDocument=_trust(
        "apigateway.amazonaws.com", "lambda.amazonaws.com"))
    second_arn = _create_function_retrying(lam, _function_args(second, gw_arn))
    assert second_arn == second_arn_expected, f"the created function ARN was {second_arn!r}"
    lam.get_waiter("function_active_v2").wait(FunctionName=second,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    role_of = lam.get_function_configuration(FunctionName=second)["Role"]
    assert role_of == gw_arn, f"the function's role reads {role_of!r}, expected the trusted role"

    _route(apigw, api_id, root, "second", uri(second_arn), gw_arn)
    _deploy(apigw, api_id)
    reached = _get_until_ok(ctx, f"{base}/second")
    assert reached.get("fn") == second, f"the stage reached {reached.get('fn')!r}, expected {second!r}"
    assert f":assumed-role/{gw_name}/{second}" in reached.get("caller", ""), (
        f"the new function ran as {reached.get('caller')!r}, expected the dual-trusted role's session")
    again = _get_until_ok(ctx, f"{base}/first")
    assert again.get("fn") == first, (
        f"after the trust change the first route reached {again.get('fn')!r}, expected {first!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

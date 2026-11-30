"""deploy-cfn-lambda-url-on-alias-reports-qualified-function-arn-and-serves-that-version."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-lambda-url-on-alias-reports-qualified-function-arn-and-serves-that-version"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_ALIAS = "live"
_STACK_WAIT_S = 420.0

_HANDLER = (
    "import json\n"
    "def handler(event, context):\n"
    "    payload = {'served_version': context.function_version,\n"
    "               'method': event['requestContext']['http']['method']}\n"
    "    return {'statusCode': 200, 'headers': {'content-type': 'application/json'},\n"
    "            'body': json.dumps(payload)}\n"
)


def _refusal(call):
    """(code, message) of the error ``call`` must raise; returning normally fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _bounded(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _await_stack(ctx, cfn, stack_id: str) -> dict:
    """The stack once it leaves every *_IN_PROGRESS state."""
    limit = _bounded(ctx, _STACK_WAIT_S)
    deadline = time.monotonic() + limit
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {limit:.0f}s")
        time.sleep(5)


def _failed_events(cfn, stack_id: str) -> list:
    out = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        out += [(e["LogicalResourceId"], e["ResourceStatus"]) for e in page["StackEvents"]
                if e["ResourceStatus"].endswith("_FAILED")]
    return out


def _remove_stack(ctx, cfn, stack_id: str) -> None:
    """Delete the stack and wait until CloudFormation reports DELETE_COMPLETE."""
    if _await_stack(ctx, cfn, stack_id)["StackStatus"] == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    final = _await_stack(ctx, cfn, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}: {_failed_events(cfn, stack_id)!r}")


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


def _http_get(ctx, url: str, *, signed: bool):
    """(status, body text) of a GET to ``url``, SigV4-signed for the lambda service when asked."""
    headers = {}
    if signed:
        creds = ctx.client("lambda")._request_signer._credentials
        if creds is None:
            raise AssertionError("no credentials are available to sign the function URL request")
        req = AWSRequest(method="GET", url=url, headers={})
        SigV4Auth(creds.get_frozen_credentials(), "lambda", ctx.region).add_auth(req)
        headers = dict(req.headers.items())
    request = urllib.request.Request(url, method="GET", headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """An AWS::Lambda::Url on an alias reports, through GetAtt FunctionArn, the ARN Lambda reads back
    for that alias's URL; the function itself gets no URL, and a signed GET runs the aliased version.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    fn = ctx.unique_name("sim2real-xsvc-urlalias-")
    stack = ctx.unique_name("sim2real-xsvc-urlalias-stk-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Role": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                       "Principal": {"Service": "lambda.amazonaws.com"}}],
                    },
                    "ManagedPolicyArns": [
                        "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"],
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            },
            "Fn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["Role", "Arn"]},
                    "Code": {"ZipFile": _HANDLER},
                    "Timeout": 10,
                },
            },
            "Published": {"Type": "AWS::Lambda::Version", "Properties": {"FunctionName": {"Ref": "Fn"}}},
            "Live": {
                "Type": "AWS::Lambda::Alias",
                "Properties": {"FunctionName": {"Ref": "Fn"}, "Name": _ALIAS,
                               "FunctionVersion": {"Fn::GetAtt": ["Published", "Version"]}},
            },
            "AliasUrl": {
                "Type": "AWS::Lambda::Url",
                "DependsOn": "Live",
                "Properties": {"TargetFunctionArn": {"Ref": "Fn"}, "Qualifier": _ALIAS,
                               "AuthType": "AWS_IAM"},
            },
        },
        "Outputs": {
            "UrlFunctionArn": {"Value": {"Fn::GetAtt": ["AliasUrl", "FunctionArn"]}},
            "UrlAddress": {"Value": {"Fn::GetAtt": ["AliasUrl", "FunctionUrl"]}},
            "PublishedVersion": {"Value": {"Fn::GetAtt": ["Published", "Version"]}},
        },
    }

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=json.dumps(template), Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(ctx, cfn, stack_id))
    created = _await_stack(ctx, cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"stack ended {created['StackStatus']!r}; failed resources {_failed_events(cfn, stack_id)!r}")
    outputs = {o["OutputKey"]: o["OutputValue"] for o in created["Outputs"]}

    qualified = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:{_ALIAS}"
    assert outputs["UrlFunctionArn"] == qualified, (
        f"GetAtt FunctionArn is {outputs['UrlFunctionArn']!r}, expected the alias-qualified "
        f"{qualified!r}")

    config = lam.get_function_url_config(FunctionName=fn, Qualifier=_ALIAS)
    assert config["FunctionArn"] == outputs["UrlFunctionArn"], (
        f"Lambda reads the URL's FunctionArn back as {config['FunctionArn']!r}, GetAtt said "
        f"{outputs['UrlFunctionArn']!r}")
    assert config["FunctionUrl"] == outputs["UrlAddress"], (
        f"Lambda's FunctionUrl {config['FunctionUrl']!r} differs from GetAtt FunctionUrl "
        f"{outputs['UrlAddress']!r}")
    assert config["AuthType"] == "AWS_IAM", f"AuthType read back as {config['AuthType']!r}"

    unqualified = _refusal(lambda: lam.get_function_url_config(FunctionName=fn))
    assert unqualified == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"the unqualified function must have no URL of its own, GetFunctionUrlConfig gave "
        f"{unqualified!r}")

    url = ctx.endpoint_url(outputs["UrlAddress"])
    status, body = 0, ""
    for attempt in range(8):
        status, body = _http_get(ctx, url, signed=True)
        if status == 200:
            break
        # a new URL can answer 403 until its authorization data has propagated
        time.sleep(min(2 ** attempt, 20))
    assert status == 200, f"signed GET through the alias URL answered {status}: {body[:300]!r}"
    served = json.loads(body)
    assert served == {"served_version": outputs["PublishedVersion"], "method": "GET"}, (
        f"the alias URL ran {served!r}, expected version {outputs['PublishedVersion']!r} via GET")

    status, body = _http_get(ctx, url, signed=False)
    assert (status, json.loads(body)) == (403, {"Message": "Forbidden"}), (
        f"an unsigned GET to an AWS_IAM URL answered {status}: {body[:300]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

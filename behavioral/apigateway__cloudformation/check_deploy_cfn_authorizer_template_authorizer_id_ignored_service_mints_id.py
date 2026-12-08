"""deploy-cfn-authorizer-template-authorizer-id-ignored-service-mints-id."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-authorizer-template-authorizer-id-ignored-service-mints-id"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

_REST_API_ID = re.compile(r"^[a-z0-9]{10}$")
_AUTHORIZER_ID = re.compile(r"^[a-z0-9]{6}$")
_CHOSEN_ID = "zz9q7k"

_HANDLER = """
def handler(event, context):
    granted = event.get("authorizationToken") == "let-me-in"
    return {
        "principalId": "token-holder",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{
                "Action": "execute-api:Invoke",
                "Effect": "Allow" if granted else "Deny",
                "Resource": event["methodArn"],
            }],
        },
    }
"""


def _template(fn_name: str, chosen_id: str) -> str:
    """A REST API with a TOKEN authorizer, backed by an in-template function, naming an id."""
    gate = {
        "RestApiId": {"Ref": "Api"},
        "Name": "header-gate",
        "Type": "TOKEN",
        "IdentitySource": "method.request.header.X-Pass",
        "AuthorizerResultTtlInSeconds": 0,
        "AuthorizerUri": {"Fn::Sub": (
            "arn:${AWS::Partition}:apigateway:${AWS::Region}:lambda:path/2015-03-31/functions/"
            "${Decider.Arn}/invocations")},
    }
    gate["AuthorizerId"] = chosen_id
    resources = {
        "Api": {"Type": "AWS::ApiGateway::RestApi",
                "Properties": {"Name": f"{fn_name}-api",
                               "EndpointConfiguration": {"Types": ["REGIONAL"]},
                               "Tags": [{"Key": "sim2real", "Value": CHECK}]}},
        "DeciderRole": {"Type": "AWS::IAM::Role",
                        "Properties": {
                            "AssumeRolePolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [{"Effect": "Allow",
                                               "Principal": {"Service": "lambda.amazonaws.com"},
                                               "Action": "sts:AssumeRole"}]},
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}},
        "Decider": {"Type": "AWS::Lambda::Function",
                    "Properties": {"FunctionName": fn_name, "Runtime": "python3.13",
                                   "Handler": "index.handler", "Timeout": 10,
                                   "Role": {"Fn::GetAtt": ["DeciderRole", "Arn"]},
                                   "Code": {"ZipFile": _HANDLER},
                                   "Tags": [{"Key": "sim2real", "Value": CHECK}]}},
        "DeciderPermission": {"Type": "AWS::Lambda::Permission",
                              "Properties": {
                                  "FunctionName": {"Ref": "Decider"},
                                  "Action": "lambda:InvokeFunction",
                                  "Principal": "apigateway.amazonaws.com",
                                  "SourceArn": {"Fn::Sub": (
                                      "arn:${AWS::Partition}:execute-api:${AWS::Region}:"
                                      "${AWS::AccountId}:${Api}/*")}}},
        "Gate": {"Type": "AWS::ApiGateway::Authorizer", "DependsOn": "DeciderPermission",
                 "Properties": gate},
    }
    outputs = {"ApiId": {"Value": {"Ref": "Api"}},
               "GateId": {"Value": {"Fn::GetAtt": ["Gate", "AuthorizerId"]}}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _settle(ctx, cfn, stack_id: str, cap_s: float = 420.0) -> dict:
    """DescribeStacks every 2 s until the status leaves *_IN_PROGRESS; raise past the budget."""
    left = ctx.time_left()
    deadline = time.monotonic() + (cap_s if left is None else min(cap_s, left - 10))
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} when the wait ran out")
        time.sleep(2)


def _drop_stack(ctx, cfn, stack_id: str) -> None:
    """Delete the stack by id and require DELETE_COMPLETE; anything else raises."""
    cfn.delete_stack(StackName=stack_id)
    status = _settle(ctx, cfn, stack_id, cap_s=300.0)["StackStatus"]
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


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


def _error(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """AuthorizerId of AWS::ApiGateway::Authorizer is read-only: a template value for it is not
    applied. API Gateway mints the id GetAtt returns, the template's value names no authorizer,
    and the minted id runs the stack's function through TestInvokeAuthorizer.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-apigateway-authorizer.html
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-xsvc-gate-id-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    stack_id = cfn.create_stack(
        StackName=fn_name, TemplateBody=_template(fn_name, _CHOSEN_ID),
        Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(ctx, cfn, stack_id))

    stack = _settle(ctx, cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"the template setting AuthorizerId ended {stack['StackStatus']!r}")
    outs = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
    api_id, gate_id = outs["ApiId"], outs["GateId"]
    assert _REST_API_ID.match(api_id), f"Ref of the RestApi is not an API id: {len(api_id)} chars"
    assert _AUTHORIZER_ID.match(gate_id), f"GetAtt AuthorizerId is not an id: {gate_id!r}"
    assert gate_id != _CHOSEN_ID, "GetAtt AuthorizerId returned the template's own value"

    listed = [(a["id"], a["name"], a["type"])
              for a in apigw.get_authorizers(restApiId=api_id)["items"]]
    assert listed == [(gate_id, "header-gate", "TOKEN")], (
        f"GetAuthorizers on the stack's API lists {listed!r}")
    got = _error(lambda: apigw.get_authorizer(restApiId=api_id, authorizerId=_CHOSEN_ID))
    assert got == ("NotFoundException", "Invalid Authorizer identifier specified"), (
        f"GetAuthorizer by the template's AuthorizerId answered {got!r}")

    verdicts = {}
    for token in ("let-me-in", "keep-out"):
        answer = apigw.test_invoke_authorizer(
            restApiId=api_id, authorizerId=gate_id, headers={"X-Pass": token})
        verdicts[token] = (answer["principalId"],
                           json.loads(answer["policy"])["Statement"][0]["Effect"])
    want = {"let-me-in": ("token-holder", "Allow"), "keep-out": ("token-holder", "Deny")}
    assert verdicts == want, f"TestInvokeAuthorizer through the GetAtt id answered {verdicts!r}"

    _drop_stack(ctx, cfn, stack_id)
    remaining = {a["id"] for page in apigw.get_paginator("get_rest_apis").paginate()
                 for a in page["items"]}
    assert api_id not in remaining, "GetRestApis still lists the API after the stack delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

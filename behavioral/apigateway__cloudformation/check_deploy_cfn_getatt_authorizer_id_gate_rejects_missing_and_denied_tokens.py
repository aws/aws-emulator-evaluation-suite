"""deploy-cfn-getatt-authorizer-id-gate-rejects-missing-and-denied-tokens."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-getatt-authorizer-id-gate-rejects-missing-and-denied-tokens"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

_STAGE = "gated"
_BODY = '{"served": "mock"}'

_DECIDER = """
def handler(event, context):
    opened = event.get("authorizationToken") == "open-sesame"
    return {
        "principalId": "bearer",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{
                "Action": "execute-api:Invoke",
                "Effect": "Allow" if opened else "Deny",
                "Resource": event["methodArn"],
            }],
        },
    }
"""


def _template(fn_name: str) -> str:
    """A REST API whose GET / is guarded by a TOKEN authorizer named through Fn::GetAtt."""
    tag = [{"Key": "sim2real", "Value": CHECK}]
    resources = {
        "Api": {"Type": "AWS::ApiGateway::RestApi",
                "Properties": {"Name": f"{fn_name}-api", "Tags": tag,
                               "EndpointConfiguration": {"Types": ["REGIONAL"]}}},
        "DeciderRole": {"Type": "AWS::IAM::Role",
                        "Properties": {"Tags": tag, "AssumeRolePolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                           "Principal": {"Service": "lambda.amazonaws.com"}}]}}},
        "Decider": {"Type": "AWS::Lambda::Function",
                    "Properties": {"FunctionName": fn_name, "Runtime": "python3.13",
                                   "Handler": "index.handler", "Timeout": 10, "Tags": tag,
                                   "Role": {"Fn::GetAtt": ["DeciderRole", "Arn"]},
                                   "Code": {"ZipFile": _DECIDER}}},
        "MayInvoke": {"Type": "AWS::Lambda::Permission",
                      "Properties": {"FunctionName": {"Ref": "Decider"},
                                     "Action": "lambda:InvokeFunction",
                                     "Principal": "apigateway.amazonaws.com",
                                     "SourceArn": {"Fn::Sub": (
                                         "arn:${AWS::Partition}:execute-api:${AWS::Region}:"
                                         "${AWS::AccountId}:${Api}/*")}}},
        "Gate": {"Type": "AWS::ApiGateway::Authorizer", "DependsOn": "MayInvoke",
                 "Properties": {
                     "RestApiId": {"Ref": "Api"}, "Name": "bearer-gate", "Type": "TOKEN",
                     "IdentitySource": "method.request.header.X-Ticket",
                     "AuthorizerResultTtlInSeconds": 0,
                     "AuthorizerUri": {"Fn::Sub": (
                         "arn:${AWS::Partition}:apigateway:${AWS::Region}:lambda:path/"
                         "2015-03-31/functions/${Decider.Arn}/invocations")}}},
        "RootGet": {"Type": "AWS::ApiGateway::Method",
                    "Properties": {
                        "RestApiId": {"Ref": "Api"},
                        "ResourceId": {"Fn::GetAtt": ["Api", "RootResourceId"]},
                        "HttpMethod": "GET", "AuthorizationType": "CUSTOM",
                        "AuthorizerId": {"Fn::GetAtt": ["Gate", "AuthorizerId"]},
                        "Integration": {
                            "Type": "MOCK",
                            "RequestTemplates": {"application/json": '{"statusCode": 200}'},
                            "IntegrationResponses": [{
                                "StatusCode": "200",
                                "ResponseTemplates": {"application/json": _BODY}}]},
                        "MethodResponses": [{"StatusCode": "200"}]}},
        "Snapshot": {"Type": "AWS::ApiGateway::Deployment", "DependsOn": "RootGet",
                     "Properties": {"RestApiId": {"Ref": "Api"}, "StageName": _STAGE}},
    }
    outputs = {"ApiId": {"Value": {"Ref": "Api"}},
               "GateId": {"Value": {"Fn::GetAtt": ["Gate", "AuthorizerId"]}}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _settle(ctx, cfn, stack_id: str, cap_s: float = 420.0) -> dict:
    """The stack once its status leaves every *_IN_PROGRESS one; raise past the budget."""
    left = ctx.time_left()
    deadline = time.monotonic() + (cap_s if left is None else min(cap_s, left - 10))
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} when the wait ran out")
        time.sleep(2)


def _remove_stack(ctx, cfn, stack_id: str) -> None:
    """DeleteStack by id, then require DELETE_COMPLETE; any other end raises."""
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


def _get(ctx, url: str, ticket: str | None) -> tuple[int, str]:
    """(status, body) of one GET of the stage root, with the X-Ticket header when given."""
    headers = {} if ticket is None else {"X-Ticket": ticket}
    answer = requests.get(url, headers=headers, timeout=20, verify=ctx.http_verify)
    return answer.status_code, answer.text


def _first_served(ctx, url: str) -> tuple[int, str]:
    """GET with the granted ticket until the new stage serves it; at most 10 tries, backing off."""
    for attempt in range(10):
        got = _get(ctx, url, "open-sesame")
        if got[0] == 200:
            return got
        time.sleep(min(2 * 2 ** attempt, 16))
    raise AssertionError(f"the stage never served the granted ticket; last answer {got!r}")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:deploy", "concern:data-plane",
      "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A method naming its authorizer through Fn::GetAtt AuthorizerId is guarded by it on the
    deployed stage: no token is refused 401, a token its function denies is refused 403, and a
    token it allows reaches the integration.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-use-lambda-authorizer.html
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-xsvc-ticket-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    stack_id = cfn.create_stack(
        StackName=fn_name, TemplateBody=_template(fn_name), Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(ctx, cfn, stack_id))

    stack = _settle(ctx, cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", f"create ended {stack['StackStatus']!r}"
    outs = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
    api_id, gate_id = outs["ApiId"], outs["GateId"]

    root = [r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"]
    assert len(root) == 1, f"the API has {len(root)} root resources"
    method = apigw.get_method(restApiId=api_id, resourceId=root[0], httpMethod="GET")
    got = (method["authorizationType"], method["authorizerId"] == gate_id)
    assert got == ("CUSTOM", True), f"GET / reads (authorizationType, names GetAtt id) {got!r}"

    url = ctx.api_url(api_id, _STAGE)
    served = _first_served(ctx, url)
    assert served == (200, _BODY), f"the granted ticket got {served!r}"

    denied = _get(ctx, url, "wrong-ticket")
    want = (403, '{"Message":"User is not authorized to access this resource with an explicit '
                 'deny in an identity-based policy"}')
    assert denied == want, f"a ticket the function denies got {denied!r}, expected {want!r}"
    missing = _get(ctx, url, None)
    assert missing == (401, '{"message":"Unauthorized"}'), f"no ticket got {missing!r}"

    again = _get(ctx, url, "open-sesame")
    assert again == (200, _BODY), f"the granted ticket after the refusals got {again!r}"

    _remove_stack(ctx, cfn, stack_id)
    remaining = {a["id"] for page in apigw.get_paginator("get_rest_apis").paginate()
                 for a in page["items"]}
    assert api_id not in remaining, "GetRestApis still lists the API after the stack delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

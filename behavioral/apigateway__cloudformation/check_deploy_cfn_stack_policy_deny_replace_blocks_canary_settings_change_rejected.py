"""deploy-cfn-stack-policy-deny-replace-blocks-canary-settings-change-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-stack-policy-deny-replace-blocks-canary-settings-change-rejected"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

_STAGE = "prod"
_CANARY = "CanaryRelease"
_GUARD = json.dumps({"Statement": [
    {"Effect": "Deny", "Action": "Update:Replace", "Principal": "*",
     "Resource": f"LogicalResourceId/{_CANARY}"},
    {"Effect": "Allow", "Action": "Update:*", "Principal": "*", "Resource": "*"},
]})
_OVERRIDE = json.dumps({"Statement": [
    {"Effect": "Allow", "Action": "Update:*", "Principal": "*", "Resource": "*"},
]})


def _template(api_name: str, percent: float, note: str) -> str:
    gateway = {"Ref": "Service"}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Service": {
                "Type": "AWS::ApiGateway::RestApi",
                "Properties": {
                    "Name": api_name,
                    "EndpointConfiguration": {"Types": ["REGIONAL"]},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            },
            "PingMethod": {
                "Type": "AWS::ApiGateway::Method",
                "Properties": {
                    "RestApiId": gateway,
                    "ResourceId": {"Fn::GetAtt": ["Service", "RootResourceId"]},
                    "HttpMethod": "GET",
                    "AuthorizationType": "AWS_IAM",
                    "Integration": {
                        "Type": "MOCK",
                        "RequestTemplates": {"application/json": "{\"statusCode\": 200}"},
                        "IntegrationResponses": [{"StatusCode": "200"}],
                    },
                    "MethodResponses": [{"StatusCode": "200"}],
                },
            },
            "StableRelease": {
                "Type": "AWS::ApiGateway::Deployment",
                "DependsOn": "PingMethod",
                "Properties": {"RestApiId": gateway, "Description": "stable"},
            },
            "ProdStage": {
                "Type": "AWS::ApiGateway::Stage",
                "Properties": {
                    "RestApiId": gateway,
                    "StageName": _STAGE,
                    "DeploymentId": {"Ref": "StableRelease"},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            },
            _CANARY: {
                "Type": "AWS::ApiGateway::Deployment",
                "DependsOn": "ProdStage",
                "Properties": {
                    "RestApiId": gateway,
                    "StageName": _STAGE,
                    "Description": note,
                    "DeploymentCanarySettings": {"PercentTraffic": percent},
                },
            },
        },
    })


def _left(ctx, cap: float) -> float:
    remaining = ctx.time_left()
    return cap if remaining is None else max(15.0, min(cap, remaining - 30))


def _settled(cfn, stack_id: str, budget_s: float) -> str:
    """Stack status once nothing is in progress; reads back off from 2 s up to 10 s."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _delete(cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    cfn.delete_stack(StackName=stack_id)
    status = _settled(cfn, stack_id, 300)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _resource_id(cfn, stack_id: str, logical: str) -> str:
    row = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)
    return row["StackResourceDetail"]["PhysicalResourceId"]


def _rows_for(cfn, stack_id: str, token: str) -> list[tuple[str, str]]:
    """(logical id, status) of the terminal resource events one update produced, oldest first."""
    rows = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        for event in page["StackEvents"]:
            if event.get("ClientRequestToken") != token:
                continue
            if event["ResourceStatus"].endswith("_IN_PROGRESS"):
                continue
            rows.append((event["LogicalResourceId"], event["ResourceStatus"]))
    return rows[::-1]


def _canary_view(apigw, api_id: str) -> tuple:
    stage = apigw.get_stage(restApiId=api_id, stageName=_STAGE)
    canary = stage.get("canarySettings", {})
    return stage["deploymentId"], canary.get("deploymentId"), canary.get("percentTraffic")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A stack policy denying Update:Replace on a canary Deployment still lets its Description update
    in place but rolls back a new DeploymentCanarySettings, which needs a replacement, until overridden.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/protect-stack-resources.html
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    stack_name = ctx.unique_name("sim2real-xsvc-guard-")
    api_name = ctx.unique_name("sim2real-xsvc-guardapi-")

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_template(api_name, 10.0, "canary one"),
        StackPolicyBody=_GUARD, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete(cfn, sid))
    status = _settled(cfn, stack_id, _left(ctx, 420))
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}, expected CREATE_COMPLETE"
    api_id = _resource_id(cfn, stack_id, "Service")
    stable = _resource_id(cfn, stack_id, "StableRelease")
    canary = _resource_id(cfn, stack_id, _CANARY)

    # Control: an in-place property of the guarded deployment is allowed by the policy.
    cfn.update_stack(StackName=stack_id, TemplateBody=_template(api_name, 10.0, "canary two"),
                     ClientRequestToken="describe-in-place")
    status = _settled(cfn, stack_id, _left(ctx, 300))
    assert status == "UPDATE_COMPLETE", f"an in-place Description update ended {status!r}"
    assert _resource_id(cfn, stack_id, _CANARY) == canary, "a Description update replaced the deployment"
    note = apigw.get_deployment(restApiId=api_id, deploymentId=canary)["description"]
    assert note == "canary two", f"the deployment description after the update is {note!r}"

    # The break: a new canary percentage needs a replacement, which the policy denies.
    cfn.update_stack(StackName=stack_id, TemplateBody=_template(api_name, 30.0, "canary two"),
                     ClientRequestToken="replace-denied")
    status = _settled(cfn, stack_id, _left(ctx, 300))
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"a replacement the stack policy denies ended {status!r}, expected UPDATE_ROLLBACK_COMPLETE"
    )
    denied = [r for r in _rows_for(cfn, stack_id, "replace-denied") if r[0] == _CANARY]
    # The denial fails the resource, then the rollback restores it unchanged.
    assert denied == [(_CANARY, "UPDATE_FAILED"), (_CANARY, "UPDATE_COMPLETE")], (
        f"the guarded deployment's terminal events for the denied update were {denied!r}"
    )
    assert _resource_id(cfn, stack_id, _CANARY) == canary, "the denied update swapped the deployment"
    view = _canary_view(apigw, api_id)
    assert view == (stable, canary, 10.0), (
        f"after the denied update the stage serves base={view[0] == stable!r}, canary on the "
        f"original={view[1] == canary!r} at {view[2]!r}%, expected the original at 10.0%"
    )

    # Restore: the identical change succeeds under an override policy for this one update.
    cfn.update_stack(StackName=stack_id, TemplateBody=_template(api_name, 30.0, "canary two"),
                     StackPolicyDuringUpdateBody=_OVERRIDE, ClientRequestToken="replace-allowed")
    status = _settled(cfn, stack_id, _left(ctx, 420))
    assert status == "UPDATE_COMPLETE", f"the overridden replacement ended {status!r}"
    successor = _resource_id(cfn, stack_id, _CANARY)
    assert successor != canary, "the overridden update kept the original deployment"
    view = _canary_view(apigw, api_id)
    assert view == (stable, successor, 30.0), (
        f"after the override the stage serves base={view[0] == stable!r}, canary on the new "
        f"deployment={view[1] == successor!r} at {view[2]!r}%, expected 30.0%"
    )
    got = _refusal(lambda: apigw.get_deployment(restApiId=api_id, deploymentId=canary))
    assert got == ("NotFoundException", "Invalid Deployment identifier specified"), (
        f"reading the replaced deployment gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

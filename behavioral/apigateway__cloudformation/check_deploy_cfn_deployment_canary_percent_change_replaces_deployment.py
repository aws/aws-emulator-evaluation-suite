"""deploy-cfn-deployment-canary-percent-change-replaces-deployment."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-deployment-canary-percent-change-replaces-deployment"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

_STAGE = "live"
_TRIAL = "TrialRelease"


def _body(api_name: str, percent: float) -> str:
    api = {"Ref": "Gateway"}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Gateway": {
                "Type": "AWS::ApiGateway::RestApi",
                "Properties": {
                    "Name": api_name,
                    "EndpointConfiguration": {"Types": ["REGIONAL"]},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            },
            "RootGet": {
                "Type": "AWS::ApiGateway::Method",
                "Properties": {
                    "RestApiId": api,
                    "ResourceId": {"Fn::GetAtt": ["Gateway", "RootResourceId"]},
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
            "BaseRelease": {
                "Type": "AWS::ApiGateway::Deployment",
                "DependsOn": "RootGet",
                "Properties": {"RestApiId": api, "Description": "base release"},
            },
            "LiveStage": {
                "Type": "AWS::ApiGateway::Stage",
                "Properties": {
                    "RestApiId": api,
                    "StageName": _STAGE,
                    "DeploymentId": {"Ref": "BaseRelease"},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            },
            _TRIAL: {
                "Type": "AWS::ApiGateway::Deployment",
                "DependsOn": "LiveStage",
                "Properties": {
                    "RestApiId": api,
                    "StageName": _STAGE,
                    "Description": "trial release",
                    "DeploymentCanarySettings": {"PercentTraffic": percent},
                },
            },
        },
    })


def _wait_budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(15.0, min(cap, left - 30))


def _stack_status(cfn, stack_id: str, budget_s: float) -> str:
    """The first stack status that is not *_IN_PROGRESS, read with a backoff from 2 s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; anything else raises."""
    cfn.delete_stack(StackName=stack_id)
    status = _stack_status(cfn, stack_id, 300)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _physical(cfn, stack_id: str, logical: str) -> str:
    detail = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)
    return detail["StackResourceDetail"]["PhysicalResourceId"]


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DeploymentCanarySettings is create-only on AWS::ApiGateway::Deployment: a new canary percentage
    plans a replacement, the stage's canary then points at a new deployment and the old one is gone.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-apigateway-deployment-deploymentcanarysettings.html
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    stack_name = ctx.unique_name("sim2real-xsvc-canary-")
    api_name = ctx.unique_name("sim2real-xsvc-canaryapi-")

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_body(api_name, 10.0),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid))
    status = _stack_status(cfn, stack_id, _wait_budget(ctx, 420))
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}, expected CREATE_COMPLETE"

    api_id = _physical(cfn, stack_id, "Gateway")
    base = _physical(cfn, stack_id, "BaseRelease")
    first_trial = _physical(cfn, stack_id, _TRIAL)
    stage = apigw.get_stage(restApiId=api_id, stageName=_STAGE)
    canary = stage.get("canarySettings", {})
    assert (stage["deploymentId"], canary.get("deploymentId"), canary.get("percentTraffic")) == (
        base, first_trial, 10.0
    ), (
        f"after create the stage serves base={stage['deploymentId'] == base!r}, canary on the trial "
        f"release={canary.get('deploymentId') == first_trial!r} at {canary.get('percentTraffic')!r}%"
    )

    plan = cfn.create_change_set(
        StackName=stack_id, ChangeSetName="shift-canary", ChangeSetType="UPDATE",
        TemplateBody=_body(api_name, 25.0),
    )["Id"]
    deadline = time.monotonic() + _wait_budget(ctx, 120)
    while True:
        described = cfn.describe_change_set(ChangeSetName=plan)
        if described["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {described['Status']!r} at the deadline")
        time.sleep(2)
    assert described["Status"] == "CREATE_COMPLETE", (
        f"change set ended {described['Status']!r}, expected CREATE_COMPLETE"
    )
    changes = [c["ResourceChange"] for c in described["Changes"]]
    planned = [(c["LogicalResourceId"], c["Action"], c["Replacement"]) for c in changes]
    assert planned == [(_TRIAL, "Modify", "True")], (
        f"a new canary percentage planned {planned!r}, expected only {_TRIAL} replaced"
    )
    recreation = {
        d["Target"]["Name"]: d["Target"]["RequiresRecreation"]
        for d in changes[0]["Details"] if d["Target"]["Attribute"] == "Properties"
    }
    assert recreation == {"DeploymentCanarySettings": "Always"}, (
        f"property details planned {recreation!r}"
    )

    cfn.execute_change_set(ChangeSetName=plan)
    status = _stack_status(cfn, stack_id, _wait_budget(ctx, 420))
    assert status == "UPDATE_COMPLETE", f"executing the canary shift left the stack {status!r}"

    second_trial = _physical(cfn, stack_id, _TRIAL)
    assert second_trial != first_trial, "the stack kept the original deployment after the shift"
    stage = apigw.get_stage(restApiId=api_id, stageName=_STAGE)
    canary = stage.get("canarySettings", {})
    assert (stage["deploymentId"], canary.get("deploymentId"), canary.get("percentTraffic")) == (
        base, second_trial, 25.0
    ), (
        f"after the shift the stage serves base={stage['deploymentId'] == base!r}, canary on the new "
        f"release={canary.get('deploymentId') == second_trial!r} at {canary.get('percentTraffic')!r}%"
    )
    released = apigw.get_deployment(restApiId=api_id, deploymentId=second_trial)
    assert released["description"] == "trial release", (
        f"the new deployment carries description {released.get('description')!r}"
    )
    got = _refused(lambda: apigw.get_deployment(restApiId=api_id, deploymentId=first_trial))
    assert got == ("NotFoundException", "Invalid Deployment identifier specified"), (
        f"reading the replaced deployment gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

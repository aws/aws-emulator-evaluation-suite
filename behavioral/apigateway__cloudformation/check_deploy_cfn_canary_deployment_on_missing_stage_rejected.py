"""deploy-cfn-canary-deployment-on-missing-stage-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-canary-deployment-on-missing-stage-rejected"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

_TRIAL = "PilotTrial"
_STAGE = "pilot"


def _template(api_id: str) -> str:
    """One deployment of ``api_id`` to stage ``pilot`` carrying canary settings."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            _TRIAL: {
                "Type": "AWS::ApiGateway::Deployment",
                "Properties": {
                    "RestApiId": api_id,
                    "StageName": _STAGE,
                    "DeploymentCanarySettings": {"PercentTraffic": 25},
                },
            },
        },
    })


def _budget(ctx, want_s: float) -> float:
    """``want_s``, cut down to what the runner leaves minus a margin for teardown."""
    return max(30.0, min(want_s, ctx.time_left() - 120.0))


def _settle(cfn, stack_id: str, budget_s: float) -> str:
    """The stack status once no *_IN_PROGRESS status remains; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop(cfn, stack_id: str) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; any other end raises."""
    cfn.delete_stack(StackName=stack_id)
    status = _settle(cfn, stack_id, 300)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _drop_api(apigw, api_id: str) -> None:
    """Delete the REST API; only its own not-found answer counts as already gone."""
    try:
        apigw.delete_rest_api(restApiId=api_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _resource_statuses(cfn, stack_id: str, logical: str) -> set[str]:
    """Every status the stack's events record for ``logical``."""
    seen, token = set(), None
    while True:
        kw = {"StackName": stack_id}
        if token:
            kw["NextToken"] = token
        page = cfn.describe_stack_events(**kw)
        seen.update(
            e["ResourceStatus"] for e in page["StackEvents"] if e["LogicalResourceId"] == logical
        )
        token = page.get("NextToken")
        if not token:
            return seen


def _failure_reasons(cfn, stack_id: str, logical: str) -> list[str]:
    """The ResourceStatusReason of every CREATE_FAILED event the stack records for ``logical``."""
    found, token = [], None
    while True:
        kw = {"StackName": stack_id}
        if token:
            kw["NextToken"] = token
        page = cfn.describe_stack_events(**kw)
        found.extend(
            e.get("ResourceStatusReason", "") for e in page["StackEvents"]
            if e["LogicalResourceId"] == logical and e["ResourceStatus"] == "CREATE_FAILED"
        )
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Deployment with DeploymentCanarySettings must name an existing stage: against a missing
    stage the create fails and rolls back, leaving no deployment; once the stage exists it succeeds.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/create-canary-deployment.html
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    name = ctx.unique_name("sim2real-xsvc-canstage-")

    api_id = apigw.create_rest_api(
        name=name, endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda aid=api_id: _drop_api(apigw, aid))
    root = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET",
                     authorizationType="AWS_IAM")
    apigw.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                              statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                                   statusCode="200", responseTemplates={"application/json": ""})

    refused_id = cfn.create_stack(
        StackName=f"{name}-a", TemplateBody=_template(api_id),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=refused_id: _drop(cfn, sid))
    status = _settle(cfn, refused_id, _budget(ctx, 300))
    assert status == "ROLLBACK_COMPLETE", (
        f"a canary deployment to a missing stage left the stack {status!r}, "
        "expected ROLLBACK_COMPLETE"
    )
    statuses = _resource_statuses(cfn, refused_id, _TRIAL)
    assert "CREATE_FAILED" in statuses and "CREATE_COMPLETE" not in statuses, (
        f"the trial deployment's recorded statuses were {sorted(statuses)!r}"
    )
    reasons = _failure_reasons(cfn, refused_id, _TRIAL)
    assert len(reasons) == 1, f"the trial deployment recorded {len(reasons)} CREATE_FAILED events"
    refusal = (
        f"Invalid deployment content specified.Stage {_STAGE} must already be created "
        "before making a canary release deployment"
    )
    head = f'Resource handler returned message: "{refusal} (Service: ApiGateway, Status Code: 400, '
    tail = ", HandlerErrorCode: InvalidRequest)"
    assert reasons[0].startswith(head) and reasons[0].endswith(tail), (
        f"the trial deployment failed for {reasons[0]!r}, expected API Gateway's 400 {refusal!r}"
    )
    left = apigw.get_deployments(restApiId=api_id).get("items", [])
    assert left == [], f"the refused create left {len(left)} deployment(s) on the API"
    got = _refusal(lambda: apigw.get_stage(restApiId=api_id, stageName=_STAGE))
    assert got == ("NotFoundException", "Invalid stage identifier specified"), (
        f"reading the stage after the refused create answered {got!r}"
    )
    _drop(cfn, refused_id)

    # The legal neighbour: the same template once the stage it names exists.
    main_id = apigw.create_deployment(restApiId=api_id, stageName=_STAGE)["id"]
    accepted_id = cfn.create_stack(
        StackName=f"{name}-b", TemplateBody=_template(api_id),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=accepted_id: _drop(cfn, sid))
    status = _settle(cfn, accepted_id, _budget(ctx, 300))
    assert status == "CREATE_COMPLETE", (
        f"the canary deployment to an existing stage left the stack {status!r}"
    )
    trial_id = cfn.describe_stack_resource(StackName=accepted_id, LogicalResourceId=_TRIAL)[
        "StackResourceDetail"]["PhysicalResourceId"]
    stage = apigw.get_stage(restApiId=api_id, stageName=_STAGE)
    assert stage["deploymentId"] == main_id, "the canary deployment displaced the stage's main one"
    canary = stage.get("canarySettings", {})
    assert canary.get("deploymentId") == trial_id, (
        "the stage canary does not point at the stack's deployment"
    )
    assert canary.get("percentTraffic") == 25.0, (
        f"stage canary percentTraffic is {canary.get('percentTraffic')!r}, expected 25.0"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

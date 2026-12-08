"""deploy-cfn-deployment-canary-settings-change-replaces-canary-deployment."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-deployment-canary-settings-change-replaces-canary-deployment"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

_STAGE = "live"
_CANARY = "TrialDeployment"
_BASE = "MainDeployment"


def _estate(stack: str, tier: str) -> str:
    """An IAM-authorized MOCK GET echoing the stage variable ``tier``; the main deployment owns
    the stage and the trial deployment sends all traffic to a canary that overrides ``tier``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Api": {
                "Type": "AWS::ApiGateway::RestApi",
                "Properties": {
                    "Name": stack,
                    "EndpointConfiguration": {"Types": ["REGIONAL"]},
                    "Tags": [{"Key": "sim2real", "Value": stack}],
                },
            },
            "RootGet": {
                "Type": "AWS::ApiGateway::Method",
                "Properties": {
                    "RestApiId": {"Ref": "Api"},
                    "ResourceId": {"Fn::GetAtt": ["Api", "RootResourceId"]},
                    "HttpMethod": "GET",
                    "AuthorizationType": "AWS_IAM",
                    "Integration": {
                        "Type": "MOCK",
                        "RequestTemplates": {"application/json": '{"statusCode": 200}'},
                        "IntegrationResponses": [{
                            "StatusCode": "200",
                            "ResponseTemplates": {"application/json": "$stageVariables.tier"},
                        }],
                    },
                    "MethodResponses": [{"StatusCode": "200"}],
                },
            },
            _BASE: {
                "Type": "AWS::ApiGateway::Deployment",
                "DependsOn": "RootGet",
                "Properties": {
                    "RestApiId": {"Ref": "Api"},
                    "StageName": _STAGE,
                    "StageDescription": {"Variables": {"tier": "main"}},
                },
            },
            _CANARY: {
                "Type": "AWS::ApiGateway::Deployment",
                "DependsOn": _BASE,
                "Properties": {
                    "RestApiId": {"Ref": "Api"},
                    "StageName": _STAGE,
                    "DeploymentCanarySettings": {
                        "PercentTraffic": 100,
                        "StageVariableOverrides": {"tier": tier},
                    },
                },
            },
        },
        "Outputs": {"ApiId": {"Value": {"Ref": "Api"}}},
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _physical(cfn, stack_id: str, logical: str) -> str:
    return cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)[
        "StackResourceDetail"]["PhysicalResourceId"]


def _tls(verify) -> ssl.SSLContext:
    """An SSL context honouring the runner's ``http_verify`` value."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _signed_get(ctx, url: str) -> tuple[int | None, str]:
    """(status, body) of a SigV4-signed (execute-api) GET; a transport error gives (None, repr)."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "the runner handed no credentials to sign the stage request with"
    signed = AWSRequest(method="GET", url=url, headers={"Accept": "application/json"})
    SigV4Auth(Credentials(key, secret, env.get("AWS_SESSION_TOKEN")), "execute-api",
              ctx.region).add_auth(signed)
    request = urllib.request.Request(url, method="GET", headers=dict(signed.headers.items()))
    try:
        with urllib.request.urlopen(request, timeout=15, context=_tls(ctx.http_verify)) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except (urllib.error.URLError, OSError) as exc:
        return None, repr(exc)


def _served(ctx, url: str, want: str, budget_s: float) -> None:
    """Poll the stage until a signed GET answers 200 with body ``want``; a stage update is
    served asynchronously, so the first reads may still see the previous canary."""
    deadline = time.monotonic() + budget_s
    while True:
        status, body = _signed_get(ctx, url)
        if status == 200 and body == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"stage GET answered {status!r} with {body[:120]!r}, expected 200 {want!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """DeploymentCanarySettings is create-only: changing it replaces the canary deployment, the
    stage's canary moves to the new one and serves its overrides, and the old deployment is gone.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-apigateway-deployment.html
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    stack = ctx.unique_name("sim2real-xsvc-canary-")
    tier_one = "trialone"
    tier_two = "trialtwo"

    stack_id = cfn.create_stack(
        StackName=stack,
        TemplateBody=_estate(stack, tier_one),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop(cfn, sid))
    status = _settle(cfn, stack_id, _budget(ctx, 300))
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}, expected CREATE_COMPLETE"

    outputs = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]
    api_id = {o["OutputKey"]: o["OutputValue"] for o in outputs}["ApiId"]
    main_id = _physical(cfn, stack_id, _BASE)
    trial_id = _physical(cfn, stack_id, _CANARY)
    stage = apigw.get_stage(restApiId=api_id, stageName=_STAGE)
    assert stage["deploymentId"] == main_id, "the stage does not serve the main deployment"
    canary = stage.get("canarySettings", {})
    assert canary.get("deploymentId") == trial_id, "the stage canary is not the trial deployment"
    assert canary.get("stageVariableOverrides") == {"tier": tier_one}, (
        f"stage canary overrides are {canary.get('stageVariableOverrides')!r}"
    )
    url = f"{ctx.api_url(api_id, _STAGE)}/"
    _served(ctx, url, tier_one, _budget(ctx, 180))

    cfn.create_change_set(
        StackName=stack_id, ChangeSetName="retrial", TemplateBody=_estate(stack, tier_two)
    )
    deadline = time.monotonic() + 120
    while True:
        plan = cfn.describe_change_set(StackName=stack_id, ChangeSetName="retrial")
        if plan["Status"] in ("CREATE_COMPLETE", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert plan["Status"] == "CREATE_COMPLETE", f"change set ended {plan['Status']!r}"
    rows = [c["ResourceChange"] for c in plan["Changes"]]
    planned = [(r["LogicalResourceId"], r["Action"], r["Replacement"]) for r in rows]
    assert planned == [(_CANARY, "Modify", "True")], f"the canary change planned {planned!r}"
    recreation = {
        d["Target"]["Name"]: d["Target"]["RequiresRecreation"]
        for d in rows[0]["Details"]
        if d["Target"]["Attribute"] == "Properties"
    }
    assert recreation == {"DeploymentCanarySettings": "Always"}, (
        f"property recreation planned {recreation!r}"
    )

    cfn.execute_change_set(StackName=stack_id, ChangeSetName="retrial")
    status = _settle(cfn, stack_id, _budget(ctx, 300))
    assert status == "UPDATE_COMPLETE", f"executing the canary change left the stack {status!r}"

    new_trial = _physical(cfn, stack_id, _CANARY)
    assert new_trial != trial_id, "the stack kept the original trial deployment after the change"
    assert _physical(cfn, stack_id, _BASE) == main_id, "the main deployment was replaced too"
    stage = apigw.get_stage(restApiId=api_id, stageName=_STAGE)
    assert stage["deploymentId"] == main_id, "the stage stopped serving the main deployment"
    canary = stage.get("canarySettings", {})
    assert canary.get("deploymentId") == new_trial, (
        "the stage canary does not point at the replacement deployment"
    )
    assert canary.get("stageVariableOverrides") == {"tier": tier_two}, (
        f"stage canary overrides after the change are {canary.get('stageVariableOverrides')!r}"
    )
    got = _refusal(lambda: apigw.get_deployment(restApiId=api_id, deploymentId=trial_id))
    assert got == ("NotFoundException", "Invalid Deployment identifier specified"), (
        f"reading the replaced trial deployment answered {got!r}"
    )
    _served(ctx, url, tier_two, _budget(ctx, 180))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

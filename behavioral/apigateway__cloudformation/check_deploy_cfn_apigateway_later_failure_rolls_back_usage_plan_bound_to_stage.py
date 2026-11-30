"""deploy-cfn-apigateway-later-failure-rolls-back-usage-plan-bound-to-stage."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-apigateway-later-failure-rolls-back-usage-plan-bound-to-stage"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

_STAGE = "live"
# No client certificate has this id, so the late stage is refused when its handler creates it.
_MISSING_CERT = "sim2realnocert"
_BUILT = ["Api", "Root", "Dep", "Stage", "Plan"]

_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<text>.*) \(Service: (?P<svc>\w+), '
    r'Status Code: (?P<http>\d+), Request ID: [^)]*\)(?: \(SDK Attempt Count: \d+\))?" '
    r'\(RequestToken: [^,]*, HandlerErrorCode: (?P<kind>\w+)\)$'
)


def _template(token: str, with_failure: bool) -> str:
    """A REST API with one MOCK method, a deployment, a stage and a usage plan naming that stage."""
    tag = [{"Key": "sim2real", "Value": token}]
    resources = {
        "Api": {"Type": "AWS::ApiGateway::RestApi", "Properties": {"Name": token, "Tags": tag}},
        "Root": {"Type": "AWS::ApiGateway::Method", "Properties": {
            "RestApiId": {"Ref": "Api"}, "ResourceId": {"Fn::GetAtt": ["Api", "RootResourceId"]},
            "HttpMethod": "GET", "AuthorizationType": "NONE",
            "Integration": {"Type": "MOCK",
                            "RequestTemplates": {"application/json": '{"statusCode": 200}'},
                            "IntegrationResponses": [{"StatusCode": "200"}]},
            "MethodResponses": [{"StatusCode": "200"}]}},
        "Dep": {"Type": "AWS::ApiGateway::Deployment", "DependsOn": "Root",
                "Properties": {"RestApiId": {"Ref": "Api"}}},
        "Stage": {"Type": "AWS::ApiGateway::Stage", "Properties": {
            "RestApiId": {"Ref": "Api"}, "DeploymentId": {"Ref": "Dep"}, "StageName": _STAGE,
            "Tags": tag}},
        "Plan": {"Type": "AWS::ApiGateway::UsagePlan", "Properties": {
            "UsagePlanName": token,
            "ApiStages": [{"ApiId": {"Ref": "Api"}, "Stage": {"Ref": "Stage"}}],
            "Tags": tag}},
    }
    if with_failure:
        resources["Bad"] = {"Type": "AWS::ApiGateway::Stage", "DependsOn": "Plan", "Properties": {
            "RestApiId": {"Ref": "Api"}, "DeploymentId": {"Ref": "Dep"}, "StageName": "late",
            "ClientCertificateId": _MISSING_CERT}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _settle(cfn, stack_id: str, budget_s: float = 600.0) -> dict:
    """The stack once it leaves every *_IN_PROGRESS status; backs off from 2 s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait; anything but DELETE_COMPLETE raises."""
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id)
    if final["StackStatus"] != "DELETE_COMPLETE":
        raise RuntimeError(
            f"stack delete ended {final['StackStatus']!r}: {final.get('StackStatusReason')!r}")


def _events(cfn, stack_id: str) -> list:
    """All stack events, oldest first."""
    out = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        out.extend(page["StackEvents"])
    return out[::-1]


def _refusal(call) -> tuple:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, it returned {result!r}")


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A resource failing after a usage plan bound to a stage rolls the stack back to
    ROLLBACK_COMPLETE: the plan is deleted before its stage and GetUsagePlan then answers not found."""
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")

    stacks = {}
    for label, broken in (("ok", False), ("bad", True)):
        name = ctx.unique_name(f"sim2real-xsvc-uprb-{label}-")
        stack_id = cfn.create_stack(
            StackName=name, TemplateBody=_template(name, broken),
            Tags=[{"Key": "sim2real", "Value": name}])["StackId"]
        ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
        stacks[label] = stack_id

    # Control: without the failing resource the plan exists and names the stack's stage.
    ok = _settle(cfn, stacks["ok"])
    assert ok["StackStatus"] == "CREATE_COMPLETE", (
        f"control stack ended {ok['StackStatus']!r} ({ok.get('StackStatusReason')!r})")
    phys = {r["LogicalResourceId"]: r["PhysicalResourceId"]
            for r in cfn.describe_stack_resources(StackName=stacks["ok"])["StackResources"]}
    plan = apigw.get_usage_plan(usagePlanId=phys["Plan"])
    bound = [(s.get("apiId") == phys["Api"], s.get("stage")) for s in plan.get("apiStages", [])]
    assert bound == [(True, _STAGE)], (
        f"control usage plan apiStages as (is the stack's API, stage): {bound!r}, "
        f"expected [(True, {_STAGE!r})]")

    # The broken twin rolls back, and only the late stage failed.
    bad = _settle(cfn, stacks["bad"])
    events = _events(cfn, stacks["bad"])
    failures = [(e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
                for e in events if e["ResourceStatus"].endswith("_FAILED")
                and e["LogicalResourceId"] != e["StackName"]]
    assert bad["StackStatus"] == "ROLLBACK_COMPLETE", (
        f"stack ended {bad['StackStatus']!r} ({bad.get('StackStatusReason')!r}); resource "
        f"failures: {failures!r}")
    assert [f[:2] for f in failures] == [("Bad", "CREATE_FAILED")], (
        f"expected only Bad to fail, and only at create; failures were {failures!r}")

    created = {e["LogicalResourceId"]: e["PhysicalResourceId"] for e in events
               if e["ResourceStatus"] == "CREATE_COMPLETE" and e["LogicalResourceId"] in _BUILT}
    assert sorted(created) == sorted(_BUILT), (
        f"resources completed before the failure: {sorted(created)!r}, expected {sorted(_BUILT)!r}")

    # Rollback order: the plan is gone before deletion of the stage it names starts.
    def first(lid: str, status: str):
        return next((e["Timestamp"] for e in events
                     if e["LogicalResourceId"] == lid and e["ResourceStatus"] == status), None)

    plan_gone, stage_start = first("Plan", "DELETE_COMPLETE"), first("Stage", "DELETE_IN_PROGRESS")
    assert plan_gone is not None and stage_start is not None and plan_gone <= stage_start, (
        f"usage plan DELETE_COMPLETE at {plan_gone!r}, stage DELETE_IN_PROGRESS at "
        f"{stage_start!r}; the plan must be deleted before the stage it names")

    statuses = {r["LogicalResourceId"]: r["ResourceStatus"]
                for r in cfn.describe_stack_resources(StackName=stacks["bad"])["StackResources"]}
    want_statuses = {lid: "DELETE_COMPLETE" for lid in _BUILT + ["Bad"]}
    assert statuses == want_statuses, (
        f"resource statuses after rollback: {statuses!r}, expected {want_statuses!r}")

    # API Gateway's own answer for the rolled-back plan and API.
    got_plan = _refusal(lambda: apigw.get_usage_plan(usagePlanId=created["Plan"]))
    assert got_plan == ("NotFoundException", "Invalid Usage Plan ID specified"), (
        f"GetUsagePlan for the rolled-back plan: {got_plan!r}")
    api_id = created["Api"]
    got_api = _refusal(lambda: apigw.get_rest_api(restApiId=api_id))
    assert got_api == ("NotFoundException", f"Invalid API identifier specified {ctx.account}:{api_id}"), (
        f"GetRestApi for the rolled-back API: {got_api!r}")

    # The late stage failed on API Gateway's own refusal of the unknown certificate.
    parsed = _HANDLER_REASON.match(failures[0][2] or "")
    assert parsed is not None, f"Bad's failure is not a handler message: {failures[0][2]!r}"
    got = (parsed["text"], parsed["svc"], parsed["http"], parsed["kind"])
    want = ("Invalid client certificate id specified", "ApiGateway", "400",
            "InvalidRequest")
    assert got == want, f"Bad's failure: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

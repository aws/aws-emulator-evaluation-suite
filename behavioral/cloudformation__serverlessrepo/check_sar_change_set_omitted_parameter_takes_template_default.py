"""sar-change-set-omitted-parameter-takes-template-default."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sar-change-set-omitted-parameter-takes-template-default"
GROUP = "deploy-sar-changeset"
SERVICES = ["cloudformation", "serverlessrepo"]

_VERSION = "2.1.0"
_TIER_DEFAULT = "bronze"
_TIER_OVERRIDE = "silver"
_REGION_LABEL_DEFAULT = "west-coast-label"
_TEMPLATE = f"""AWSTemplateFormatVersion: '2010-09-09'
Transform: AWS::Serverless-2016-10-31
Parameters:
  Tier:
    Type: String
    Default: {_TIER_DEFAULT}
    AllowedValues: [{_TIER_DEFAULT}, {_TIER_OVERRIDE}]
  RegionLabel:
    Type: String
    Default: {_REGION_LABEL_DEFAULT}
Resources:
  Anchor:
    Type: AWS::CloudFormation::WaitConditionHandle
Outputs:
  TierOut:
    Value: !Ref Tier
  RegionLabelOut:
    Value: !Ref RegionLabel
"""
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_STACK_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60))


def _stack_status(cfn, stack_id: str, terminal, budget_s: float) -> str:
    """Poll the stack by id until its status is in ``terminal``; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; any other end raises."""
    cfn.delete_stack(StackName=stack_id)
    status = _stack_status(cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, 300.0)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _arn_prefix(ctx, service: str) -> str:
    """The pattern of an ARN's partition, service, Region and account for this run."""
    return rf"arn:[^:]+:{service}:{re.escape(ctx.region)}:{ctx.account}:"


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A change set from an application takes the template Default for a parameter the request
    omits, beside the one it overrides, and the executed stack resolves both to those values.

    Reference: https://docs.aws.amazon.com/serverlessrepo/latest/devguide/applications-applicationid-changesets.html
    """
    sar = ctx.client("serverlessrepo")
    cfn = ctx.client("cloudformation")

    app_name = ctx.unique_name("sim2real-xsvc-sardef-")
    app_id = sar.create_application(
        Name=app_name,
        Author="sim2real-checks",
        Description="application with defaulted template parameters",
        SemanticVersion=_VERSION,
        TemplateBody=_TEMPLATE,
    )["ApplicationId"]
    ctx.on_cleanup(_teardown(lambda: sar.delete_application(ApplicationId=app_id),
                             "NotFoundException"))
    assert re.fullmatch(rf"{_arn_prefix(ctx, 'serverlessrepo')}applications/{re.escape(app_name)}",
                        app_id), f"the application was created with id {app_id!r}"

    requested = ctx.unique_name("sim2real-xsvc-sardef-")
    planned = sar.create_cloud_formation_change_set(
        ApplicationId=app_id, SemanticVersion=_VERSION, StackName=requested,
        ParameterOverrides=[{"Name": "Tier", "Value": _TIER_OVERRIDE}],
    )
    stack_id, change_set_id = planned["StackId"], planned["ChangeSetId"]
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack_id))
    assert re.fullmatch(rf"{_arn_prefix(ctx, 'cloudformation')}stack/serverlessrepo-"
                        rf"{re.escape(requested)}/{_UUID}", stack_id), (
        f"the change set targets stack {stack_id!r}"
    )
    assert re.fullmatch(rf"{_arn_prefix(ctx, 'cloudformation')}changeSet/[A-Za-z][-A-Za-z0-9]*/"
                        rf"{_UUID}", change_set_id), f"the change set has id {change_set_id!r}"

    deadline = time.monotonic() + _cap(ctx, 300.0)
    plan = cfn.describe_change_set(ChangeSetName=change_set_id)
    while plan["Status"] in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
        assert time.monotonic() < deadline, f"change set still {plan['Status']!r} at the deadline"
        time.sleep(2)
        plan = cfn.describe_change_set(ChangeSetName=change_set_id)
    assert (plan["Status"], plan["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"the change set ended {plan['Status']!r} / {plan['ExecutionStatus']!r}"
    )
    expected = {"Tier": _TIER_OVERRIDE, "RegionLabel": _REGION_LABEL_DEFAULT}
    planned_params = {p["ParameterKey"]: p["ParameterValue"] for p in plan["Parameters"]}
    assert planned_params == expected, (
        f"the change set carries parameters {planned_params!r}, expected {expected!r}: the "
        f"omitted RegionLabel takes the template Default"
    )

    cfn.execute_change_set(ChangeSetName=change_set_id)
    status = _stack_status(cfn, stack_id, _STACK_TERMINAL, _cap(ctx, 600.0))
    assert status == "CREATE_COMPLETE", f"executing the change set left the stack {status!r}"

    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    live_params = {p["ParameterKey"]: p["ParameterValue"] for p in stack["Parameters"]}
    assert live_params == expected, (
        f"the deployed stack holds parameters {live_params!r}, expected {expected!r}"
    )
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
    assert outputs == {"TierOut": _TIER_OVERRIDE, "RegionLabelOut": _REGION_LABEL_DEFAULT}, (
        f"the deployed stack resolved outputs {outputs!r}"
    )
    anchor = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Anchor")
    detail = anchor["StackResourceDetail"]
    assert (detail["ResourceType"], detail["ResourceStatus"]) == (
        "AWS::CloudFormation::WaitConditionHandle", "CREATE_COMPLETE"), (
        f"the template's resource reads back as {detail['ResourceType']!r} "
        f"in {detail['ResourceStatus']!r}"
    )
    stack_tags = {t["Key"]: t["Value"] for t in stack["Tags"]}
    assert stack_tags.get("serverlessrepo:semanticVersion") == _VERSION, (
        f"the deployed stack carries tags {stack_tags!r}, without the deployed version"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

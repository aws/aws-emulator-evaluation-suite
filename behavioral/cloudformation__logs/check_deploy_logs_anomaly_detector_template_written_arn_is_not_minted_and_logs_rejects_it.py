"""deploy-logs-anomaly-detector-template-written-arn-is-not-minted-and-logs-rejects-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-logs-anomaly-detector-template-written-arn-is-not-minted-and-logs-rejects-it"
GROUP = "deploy"
SERVICES = ["cloudformation", "logs"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name>; the cleanup is registered first so an accepted stack is
    deleted even if the call raises."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


# ---- Check-specific: the template, then run(). ----

# A well-formed detector id that this check never had CloudWatch Logs mint.
_WRITTEN_ID = "00000000-0000-4000-8000-000000000000"


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _template(group):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Group": {"Type": "AWS::Logs::LogGroup",
                      "Properties": {"LogGroupName": group, "RetentionInDays": 1}},
            "Detector": {"Type": "AWS::Logs::LogAnomalyDetector", "Properties": {
                "EvaluationFrequency": "THIRTY_MIN",
                "LogGroupArnList": [{"Fn::GetAtt": ["Group", "Arn"]}],
                "AnomalyDetectorArn": {"Fn::Sub": "arn:${AWS::Partition}:logs:${AWS::Region}:"
                                                  "${AWS::AccountId}:anomaly-detector:"
                                                  + _WRITTEN_ID},
            }},
        },
        "Outputs": {
            "DetectorArn": {"Value": {"Fn::GetAtt": ["Detector", "AnomalyDetectorArn"]}},
        },
    })


def _group_arn(logs, name):
    """The bare ARN DescribeLogGroups reports for the log group named exactly ``name``."""
    found = [g["logGroupArn"] for g in paginate(logs, "describe_log_groups", "logGroups",
                                                 logGroupNamePrefix=name)
             if g["logGroupName"] == name]
    assert len(found) == 1, f"DescribeLogGroups lists {len(found)} groups named the stack's group"
    return found[0]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A template that writes the read-only AnomalyDetectorArn still deploys, but the service mints
    the ARN: GetAtt returns the minted one, which reads the detector, and Logs refuses the written one.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-logs-loganomalydetector.html
    """
    cf = ctx.client("cloudformation")
    logs = ctx.client("logs")
    stack = ctx.unique_name("sim2real-xsvc-adwr-")
    group = ctx.unique_name("sim2real-xsvc-adwr-grp-")

    stack_id = create_stack(ctx, cf, stack, _template(group))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"a template-written read-only ARN must not block the create; stack ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    written = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:anomaly-detector:{_WRITTEN_ID}"
    minted = stack_outputs(cf, stack_id)["DetectorArn"]
    form = rf"arn:{re.escape(partition)}:logs:{re.escape(ctx.region)}:{ctx.account}" \
           r":anomaly-detector:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    assert re.fullmatch(form, minted), (
        f"GetAtt AnomalyDetectorArn is not an anomaly-detector ARN: {minted!r}"
    )
    assert minted != written, "GetAtt AnomalyDetectorArn returned the ARN the template wrote"

    # Positive control: the minted ARN is the one Logs lists for the group and it reads back.
    group_arn = _group_arn(logs, group)
    listed = until(lambda: paginate(logs, "list_log_anomaly_detectors", "anomalyDetectors",
                                    filterLogGroupArn=group_arn), bool)
    arns = [d["anomalyDetectorArn"] for d in listed]
    assert arns == [minted], f"Logs lists {arns!r} for the group; GetAtt is the minted ARN"
    read = logs.get_log_anomaly_detector(anomalyDetectorArn=minted)
    assert (read["evaluationFrequency"], read["logGroupArnList"]) == ("THIRTY_MIN", [group_arn]), (
        f"GetLogAnomalyDetector by the minted ARN read {read!r}"
    )

    # The written ARN names no detector: Logs refuses a read and an update of it.
    # The message ends with the refused ARN; the fixed text before it is graded exactly.
    want = ("ResourceNotFoundException", "The specified ARN does not exist or already deleted : ")
    code, message = _refusal(lambda: logs.get_log_anomaly_detector(anomalyDetectorArn=written))
    assert message.endswith(written), "GetLogAnomalyDetector's refusal does not end with the ARN"
    got = (code, message.removesuffix(written))
    assert got == want, f"GetLogAnomalyDetector of the written ARN: expected {want!r}, got {got!r}"
    code, message = _refusal(lambda: logs.update_log_anomaly_detector(anomalyDetectorArn=written,
                                                                      enabled=True))
    assert message.endswith(written), "UpdateLogAnomalyDetector's refusal does not end with the ARN"
    got = (code, message.removesuffix(written))
    assert got == want, f"UpdateLogAnomalyDetector of the written ARN: expected {want!r}, got {got!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

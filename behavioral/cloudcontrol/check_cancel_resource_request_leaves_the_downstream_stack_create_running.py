"""cancel-resource-request-leaves-the-downstream-stack-create-running."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-resource-request-leaves-the-downstream-stack-create-running"
GROUP = "lifecycle"
SERVICES = ["cloudcontrol", "cloudformation"]

STACK_TYPE = "AWS::CloudFormation::Stack"
STACK_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
REQUEST_DONE = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}
STACK_DONE = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"}
# A wait condition that only this check's signal completes: the stack create stays running
# until the check chooses to finish it.
HOLD = json.dumps({
    "Resources": {
        "Hold": {
            "Type": "AWS::CloudFormation::WaitCondition",
            "CreationPolicy": {"ResourceSignal": {"Count": 1, "Timeout": "PT15M"}},
        },
        "Marker": {
            "Type": "AWS::CloudFormation::WaitConditionHandle",
            "DependsOn": "Hold",
        },
    }
})


def _until(fetch, ok, limit_s, label):
    """First value of ``fetch()`` that ``ok`` accepts, read every 2 s for at most ``limit_s``."""
    stop = time.monotonic() + limit_s
    while True:
        got = fetch()
        if ok(got):
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"{label} not reached in {limit_s} s; last {got!r}")
        time.sleep(2)


def _hold_waiting(cfn, stack):
    try:
        detail = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Hold")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return False
        raise
    return detail["StackResourceDetail"]["ResourceStatus"] == "CREATE_IN_PROGRESS"


def _stack(cfn, stack):
    return cfn.describe_stacks(StackName=stack)["Stacks"][0]


def _teardown_stack(cfn, stack):
    """Signal a still-waiting hold, let the stack settle, delete it and wait it gone."""
    try:
        stack_id = _stack(cfn, stack)["StackId"]
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "ValidationError" and err["Message"].endswith("does not exist"):
            return
        raise
    if _hold_waiting(cfn, stack_id):
        cfn.signal_resource(StackName=stack_id, LogicalResourceId="Hold",
                            UniqueId="cleanup", Status="SUCCESS")
    _until(lambda: _stack(cfn, stack_id)["StackStatus"], lambda s: s in STACK_DONE, 300,
           "stack settling")
    cfn.delete_stack(StackName=stack_id)
    _until(lambda: _stack(cfn, stack_id)["StackStatus"], lambda s: s == "DELETE_COMPLETE", 300,
           "DELETE_COMPLETE")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Cancelling a stack CreateResource ends the Cloud Control request without stopping the
    stack create it started: that create still completes, and Cloud Control rolls nothing back.
    """
    cc = ctx.client("cloudcontrol")
    cfn = ctx.client("cloudformation")
    stack_name = ctx.unique_name("sim2real-cc-cxrun-")

    token = cc.create_resource(TypeName=STACK_TYPE, DesiredState=json.dumps({
        "StackName": stack_name, "TemplateBody": HOLD,
        "Tags": [{"Key": "sim2real", "Value": CHECK}]}))["ProgressEvent"]["RequestToken"]
    ctx.on_cleanup(lambda: _teardown_stack(cfn, stack_name))
    _until(lambda: _hold_waiting(cfn, stack_name), bool, 120, "the hold waiting for its signal")

    cc.cancel_resource_request(RequestToken=token)
    ended = _until(lambda: cc.get_resource_request_status(RequestToken=token)["ProgressEvent"],
                   lambda e: e["OperationStatus"] in REQUEST_DONE, 180, "the request ending")
    assert ended["OperationStatus"] == "CANCEL_COMPLETE", (
        f"the cancelled request ended {ended['OperationStatus']!r}, expected CANCEL_COMPLETE"
    )
    ident = ended["Identifier"]
    arn = (rf"arn:aws:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/"
           rf"{re.escape(stack_name)}/{STACK_UUID}")
    assert re.fullmatch(arn, ident or ""), (
        "the CANCEL_COMPLETE identifier is not an ARN of this check's stack "
        f"(stack/{stack_name}/<uuid> in this account and Region)"
    )

    # The stack create Cloud Control started is still running: its hold accepts the signal and
    # the stack goes on to finish, building the resource that depends on the hold.
    cfn.signal_resource(StackName=ident, LogicalResourceId="Hold", UniqueId="go", Status="SUCCESS")
    done = _until(lambda: _stack(cfn, ident)["StackStatus"], lambda s: s in STACK_DONE, 300,
                  "the stack create finishing")
    assert done == "CREATE_COMPLETE", f"the stack create ended {done!r}, expected CREATE_COMPLETE"
    built = {r["LogicalResourceId"]: r["ResourceStatus"]
             for r in cfn.describe_stack_resources(StackName=ident)["StackResources"]}
    assert built == {"Hold": "CREATE_COMPLETE", "Marker": "CREATE_COMPLETE"}, (
        f"the stack's resources ended {built!r}, expected Hold and Marker CREATE_COMPLETE"
    )

    # Cloud Control serves the stack it no longer tracks, and the request stays cancelled.
    model = json.loads(cc.get_resource(TypeName=STACK_TYPE, Identifier=ident)[
        "ResourceDescription"]["Properties"])
    assert (model.get("StackName"), model.get("StackStatus")) == (stack_name, "CREATE_COMPLETE"), (
        f"GetResource reads StackName {model.get('StackName')!r} and StackStatus "
        f"{model.get('StackStatus')!r}, expected {stack_name!r} and 'CREATE_COMPLETE'"
    )
    later = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]["OperationStatus"]
    assert later == "CANCEL_COMPLETE", (
        f"after the stack completed, the cancelled request reads {later!r}, not CANCEL_COMPLETE"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

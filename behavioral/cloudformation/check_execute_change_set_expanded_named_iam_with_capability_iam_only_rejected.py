"""execute-change-set-expanded-named-iam-with-capability-iam-only-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-change-set-expanded-named-iam-with-capability-iam-only-rejected"
GROUP = "error-semantics"
SERVICES = ["cloudformation", "iam"]

_TERMINAL_CHANGE_SET = ("CREATE_COMPLETE", "FAILED")
_TERMINAL_STACK = (
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
)


def _named_group_template(prefix: str) -> str:
    """A template whose Fn::ForEach loop expands into one IAM group named ``<prefix>-Audit``."""
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Transform": "AWS::LanguageExtensions",
            "Resources": {
                "Fn::ForEach::Teams": [
                    "Team",
                    ["Audit"],
                    {
                        "Team${Team}": {
                            "Type": "AWS::IAM::Group",
                            "Properties": {"GroupName": {"Fn::Sub": prefix + "-${Team}"}},
                        }
                    },
                ]
            },
        }
    )


def _refused(fn):
    """(Error.Code, Error.Message) that ``fn`` is refused with; raises when ``fn`` succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _reason_capabilities(reason: str) -> set:
    """The CAPABILITY_* tokens named in a change set's failure reason."""
    return set(re.findall(r"CAPABILITY_[A-Z_]+", reason or ""))


def _wait_change_set(cfn, change_set_id, budget_s=240.0):
    """DescribeChangeSet once the change set has settled as CREATE_COMPLETE or FAILED."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_change_set(ChangeSetName=change_set_id)
        if desc["Status"] in _TERMINAL_CHANGE_SET:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"change set never settled; last status {desc['Status']!r}")
        time.sleep(2)


def _wait_stack(cfn, stack_id, budget_s=600.0):
    """The stack's status once it is a terminal create or delete status."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _TERMINAL_STACK:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack never settled; last status {status!r}")
        time.sleep(2)


def _remove_stack(cfn, stack_id):
    """DeleteStack by id, then require DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    ended = _wait_stack(cfn, stack_id)
    if ended != "DELETE_COMPLETE":
        raise AssertionError(f"stack teardown ended {ended!r}")


def _propose(ctx, cfn, template, capabilities):
    """CreateChangeSet of type CREATE on a fresh stack; the stack's delete is registered at once."""
    created = cfn.create_change_set(
        StackName=ctx.unique_name("sim2real-behav-cfnnamed-"),
        ChangeSetName=ctx.unique_name("sim2real-cs-"),
        ChangeSetType="CREATE",
        TemplateBody=template,
        Capabilities=capabilities,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda sid=created["StackId"]: _remove_stack(cfn, sid))
    return created["StackId"], created["Id"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A transform that expands to a named IAM group needs CAPABILITY_NAMED_IAM: with CAPABILITY_IAM
    alone the change set ends FAILED naming CAPABILITY_NAMED_IAM, ExecuteChangeSet refuses it and
    IAM has no such group; with CAPABILITY_NAMED_IAM it executes and IAM reads the named group."""
    cfn = ctx.client("cloudformation")
    iam = ctx.client("iam")

    short_prefix = ctx.unique_name("sim2real-behav-grp-")
    short_stack, short_cs = _propose(
        ctx, cfn, _named_group_template(short_prefix),
        ["CAPABILITY_AUTO_EXPAND", "CAPABILITY_IAM"],
    )
    settled = _wait_change_set(cfn, short_cs)
    assert (settled["Status"], settled["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"CAPABILITY_IAM-only change set settled as "
        f"{(settled['Status'], settled['ExecutionStatus'])!r}, expected ('FAILED', 'UNAVAILABLE')"
    )
    named = _reason_capabilities(settled.get("StatusReason"))
    assert named == {"CAPABILITY_NAMED_IAM"}, (
        f"failed change set's reason names {sorted(named)!r}, expected CAPABILITY_NAMED_IAM"
    )
    assert settled.get("Changes", []) == [], f"failed change set lists {settled['Changes']!r}"

    refusal = _refused(lambda: cfn.execute_change_set(ChangeSetName=short_cs))
    want = (
        "InvalidChangeSetStatus",
        f"ChangeSet [{short_cs}] cannot be executed in its current status of [FAILED]",
    )
    assert refusal == want, f"ExecuteChangeSet answered {refusal!r}, expected {want!r}"

    # Nothing ran: the stack still only holds its change set and owns no resource.
    held = cfn.describe_stacks(StackName=short_stack)["Stacks"][0]["StackStatus"]
    assert held == "REVIEW_IN_PROGRESS", f"refused stack reads {held!r}"
    owned = cfn.describe_stack_resources(StackName=short_stack)["StackResources"]
    assert owned == [], f"refused stack owns {owned!r}"
    short_group = f"{short_prefix}-Audit"
    absent = _refused(lambda: iam.get_group(GroupName=short_group))
    expected_absent = ("NoSuchEntity", f"The group with name {short_group} cannot be found.")
    assert absent == expected_absent, (
        f"IAM GetGroup answered {absent!r}, expected {expected_absent!r}"
    )

    # The legal neighbour: the same template acknowledged with CAPABILITY_NAMED_IAM.
    prefix = ctx.unique_name("sim2real-behav-grp-")
    full_stack, full_cs = _propose(
        ctx, cfn, _named_group_template(prefix),
        ["CAPABILITY_AUTO_EXPAND", "CAPABILITY_NAMED_IAM"],
    )
    ready = _wait_change_set(cfn, full_cs)
    assert (ready["Status"], ready["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"CAPABILITY_NAMED_IAM change set settled as "
        f"{(ready['Status'], ready['ExecutionStatus'])!r}"
    )
    cfn.execute_change_set(ChangeSetName=full_cs)
    ended = _wait_stack(cfn, full_stack)
    assert ended == "CREATE_COMPLETE", f"acknowledged stack ended {ended!r}"

    group = cfn.describe_stack_resource(StackName=full_stack, LogicalResourceId="TeamAudit")
    detail = group["StackResourceDetail"]
    observed = (detail["ResourceType"], detail["ResourceStatus"], detail["PhysicalResourceId"])
    assert observed == ("AWS::IAM::Group", "CREATE_COMPLETE", f"{prefix}-Audit"), (
        f"expanded group reads {observed!r}, expected the name {prefix}-Audit"
    )
    in_iam = iam.get_group(GroupName=f"{prefix}-Audit")["Group"]["GroupName"]
    assert in_iam == f"{prefix}-Audit", f"IAM GetGroup reads {in_iam!r}, expected {prefix}-Audit"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

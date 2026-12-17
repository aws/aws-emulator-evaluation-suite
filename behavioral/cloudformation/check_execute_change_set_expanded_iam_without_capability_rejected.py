"""execute-change-set-expanded-iam-without-capability-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-change-set-expanded-iam-without-capability-rejected"
GROUP = "error-semantics"
SERVICES = ["cloudformation", "iam"]



def _expanded_iam(path: str) -> str:
    """A template whose Fn::ForEach loop expands into one unnamed IAM group under ``path``.

    The IAM resource exists only after the transform runs; a path, unlike a name, needs no
    CAPABILITY_NAMED_IAM, and it lets IAM list exactly the groups this template made.
    """
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Transform": "AWS::LanguageExtensions",
            "Resources": {
                "Fn::ForEach::Groups": [
                    "Suffix",
                    ["Readers"],
                    {"Group${Suffix}": {"Type": "AWS::IAM::Group", "Properties": {"Path": path}}},
                ]
            },
        }
    )


def _capabilities_named(reason: str) -> set:
    """The CAPABILITY_* tokens a change set's failure reason names."""
    return set(re.findall(r"CAPABILITY_[A-Z_]+", reason or ""))


def _groups_under(iam, path: str) -> list:
    """GroupNames IAM lists under ``path``."""
    pages = iam.get_paginator("list_groups").paginate(PathPrefix=path)
    return sorted(g["GroupName"] for page in pages for g in page["Groups"])

_TERMINAL_CHANGE_SET = ("CREATE_COMPLETE", "FAILED")
_TERMINAL_STACK = (
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
)


def _error(fn):
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _settled_change_set(cfn, change_set_id, budget_s=240.0):
    """Poll DescribeChangeSet until the change set is CREATE_COMPLETE or FAILED."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_change_set(ChangeSetName=change_set_id)
        if desc["Status"] in _TERMINAL_CHANGE_SET:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {desc['Status']!r} after {budget_s}s")
        time.sleep(2)


def _settled_stack(cfn, stack_id, budget_s=600.0):
    """Poll DescribeStacks until the stack reaches a terminal create or delete status."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _TERMINAL_STACK:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(2)


def _delete_stack(cfn, stack_id):
    """Delete the stack by id and wait for DELETE_COMPLETE; any other end raises."""
    cfn.delete_stack(StackName=stack_id)
    status = _settled_stack(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _open_change_set(ctx, cfn, template, capabilities):
    """Create a CREATE change set for the expanding template and register its stack's delete."""
    stack = ctx.unique_name("sim2real-behav-cfnexp-")
    created = cfn.create_change_set(
        StackName=stack,
        ChangeSetName=ctx.unique_name("sim2real-cs-"),
        ChangeSetType="CREATE",
        TemplateBody=template,
        Capabilities=capabilities,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda sid=created["StackId"]: _delete_stack(cfn, sid))
    return stack, created["StackId"], created["Id"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A change set whose transform expands to an IAM group, created without CAPABILITY_IAM, ends
    FAILED naming CAPABILITY_IAM, and ExecuteChangeSet refuses it as InvalidChangeSetStatus with
    no group in IAM; the same change set with CAPABILITY_IAM executes and IAM holds the group."""
    cfn = ctx.client("cloudformation")
    iam = ctx.client("iam")
    path = "/" + ctx.unique_name("sim2real-behav-cfnexp-") + "/"
    template = _expanded_iam(path)

    _, stack_id, cs_id = _open_change_set(ctx, cfn, template, ["CAPABILITY_AUTO_EXPAND"])
    desc = _settled_change_set(cfn, cs_id)
    assert (desc["Status"], desc["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"change set without CAPABILITY_IAM settled as "
        f"{(desc['Status'], desc['ExecutionStatus'])!r}, expected ('FAILED', 'UNAVAILABLE')"
    )
    named = _capabilities_named(desc.get("StatusReason"))
    assert named == {"CAPABILITY_IAM"}, (
        f"failed change set's reason names capabilities {sorted(named)!r}, expected CAPABILITY_IAM"
    )
    assert desc.get("Changes", []) == [], f"a failed change set listed changes: {desc['Changes']!r}"

    got = _error(lambda: cfn.execute_change_set(ChangeSetName=cs_id))
    expected = (
        "InvalidChangeSetStatus",
        f"ChangeSet [{cs_id}] cannot be executed in its current status of [FAILED]",
    )
    assert got == expected, f"ExecuteChangeSet answered {got!r}, expected {expected!r}"

    # The refused execution left the stack holding the change set only, with no resources.
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    assert stack["StackStatus"] == "REVIEW_IN_PROGRESS", (
        f"stack after the refused execution is {stack['StackStatus']!r}"
    )
    left = cfn.describe_stack_resources(StackName=stack_id)["StackResources"]
    assert left == [], f"the refused stack holds resources: {left!r}"
    stray = _groups_under(iam, path)
    assert stray == [], f"IAM lists {len(stray)} group(s) under the path after the refusal"

    # Twin: the same template acknowledged with CAPABILITY_IAM is executable and creates the group.
    twin_name, twin_id, twin_cs = _open_change_set(
        ctx, cfn, template, ["CAPABILITY_AUTO_EXPAND", "CAPABILITY_IAM"]
    )
    twin = _settled_change_set(cfn, twin_cs)
    assert (twin["Status"], twin["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"acknowledged change set settled as {(twin['Status'], twin['ExecutionStatus'])!r}"
    )
    planned = sorted(
        (c["ResourceChange"]["Action"], c["ResourceChange"]["LogicalResourceId"],
         c["ResourceChange"]["ResourceType"])
        for c in twin["Changes"]
    )
    assert planned == [("Add", "GroupReaders", "AWS::IAM::Group")], (
        f"acknowledged change set planned {planned!r}"
    )

    cfn.execute_change_set(ChangeSetName=twin_cs)
    final = _settled_stack(cfn, twin_id)
    assert final == "CREATE_COMPLETE", f"acknowledged stack ended {final!r}"
    resources = cfn.describe_stack_resources(StackName=twin_name)["StackResources"]
    made = sorted(
        (r["LogicalResourceId"], r["ResourceType"], r["ResourceStatus"]) for r in resources
    )
    assert made == [("GroupReaders", "AWS::IAM::Group", "CREATE_COMPLETE")], (
        f"acknowledged stack holds {made!r}"
    )
    physical = resources[0]["PhysicalResourceId"]
    listed = _groups_under(iam, path)
    assert listed == [physical], (
        f"IAM lists {len(listed)} group(s) under the path; expected only the stack's group"
    )
    read = iam.get_group(GroupName=physical)["Group"]
    assert (read["GroupName"], read["Path"]) == (physical, path), (
        "IAM GetGroup reads a different name or path than the stack's group"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

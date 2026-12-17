"""deleted-change-set-refused-by-describe-and-unlisted-beside-its-sibling."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-change-set-refused-by-describe-and-unlisted-beside-its-sibling"
GROUP = "change-sets"
SERVICES = ["cloudformation"]


def _body(*handles: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {h: {"Type": "AWS::CloudFormation::WaitConditionHandle"} for h in handles},
    })


def _error(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _stack_status(cfn, stack_id: str, *, budget_s: float = 240.0) -> str:
    """Poll a stack until its status no longer ends in _IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(2)


def _drop_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    status = _stack_status(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack teardown ended {status!r}, not DELETE_COMPLETE")


def _ready(cfn, change_set_id: str, *, budget_s: float = 180.0) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_change_set(ChangeSetName=change_set_id)["Status"]
        if status in ("CREATE_COMPLETE", "FAILED"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {status!r} after {budget_s}s")
        time.sleep(2)


def _listed_names(cfn, stack_id: str) -> set:
    names, token = set(), None
    while True:
        page = cfn.list_change_sets(StackName=stack_id, **({"NextToken": token} if token else {}))
        names.update(s["ChangeSetName"] for s in page.get("Summaries", []))
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once DeleteChangeSet removes one of a stack's two change sets, DescribeChangeSet refuses it
    by name, ExecuteChangeSet refuses it by id, ListChangeSets drops it, and its sibling stays
    listed and executable."""
    cfn = ctx.client("cloudformation")
    stack_name = ctx.unique_name("sim2real-cs-gone-")
    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_body("Base"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
    created = _stack_status(cfn, stack_id)
    assert created == "CREATE_COMPLETE", f"stack reached {created!r}, not CREATE_COMPLETE"

    doomed = ctx.unique_name("sim2real-cs-doomed-")
    kept = ctx.unique_name("sim2real-cs-kept-")
    doomed_id = cfn.create_change_set(StackName=stack_id, ChangeSetName=doomed, ChangeSetType="UPDATE",
                                      TemplateBody=_body("Base", "Doomed"))["Id"]
    kept_id = cfn.create_change_set(StackName=stack_id, ChangeSetName=kept, ChangeSetType="UPDATE",
                                    TemplateBody=_body("Base", "Kept"))["Id"]
    # Both change sets go with the stack; the stack teardown above covers them.
    for cs_id in (doomed_id, kept_id):
        status = _ready(cfn, cs_id)
        assert status == "CREATE_COMPLETE", f"a change set reached {status!r}, not CREATE_COMPLETE"
    deadline = time.monotonic() + 60
    before = _listed_names(cfn, stack_id)
    while not {doomed, kept} <= before and time.monotonic() < deadline:
        time.sleep(2)
        before = _listed_names(cfn, stack_id)
    assert {doomed, kept} <= before, f"ListChangeSets lacks a fresh change set after 60s: {sorted(before)!r}"

    cfn.delete_change_set(ChangeSetName=doomed, StackName=stack_id)

    gone = ("ChangeSetNotFound", "ChangeSet [<name>] does not exist")
    code, message = _error(lambda: cfn.describe_change_set(ChangeSetName=doomed, StackName=stack_id))
    got = (code, message.replace(doomed, "<name>"))
    assert got == gone, f"describing the deleted change set by name gave {got!r}"

    code, message = _error(lambda: cfn.execute_change_set(ChangeSetName=doomed_id))
    got = (code, message.replace(doomed_id, "<name>"))
    assert got == gone, f"executing the deleted change set by id gave {got!r}"

    deadline = time.monotonic() + 60
    after = _listed_names(cfn, stack_id)
    while doomed in after and time.monotonic() < deadline:
        time.sleep(2)
        after = _listed_names(cfn, stack_id)
    assert doomed not in after, "ListChangeSets still lists the deleted change set after 60s"
    assert kept in after, f"deleting one change set dropped its sibling from ListChangeSets: {sorted(after)!r}"

    # The sibling is untouched: executing it adds its own handle and none of the deleted one's.
    cfn.execute_change_set(ChangeSetName=kept_id)
    updated = _stack_status(cfn, stack_id)
    assert updated == "UPDATE_COMPLETE", f"executing the sibling left the stack {updated!r}"
    held = {r["LogicalResourceId"] for r in cfn.describe_stack_resources(
        StackName=stack_id)["StackResources"]}
    assert held == {"Base", "Kept"}, f"the stack holds {sorted(held)!r} after the sibling ran"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

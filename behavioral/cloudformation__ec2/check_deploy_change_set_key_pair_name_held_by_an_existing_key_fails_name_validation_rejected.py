"""deploy-change-set-key-pair-name-held-by-an-existing-key-fails-name-validation-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-change-set-key-pair-name-held-by-an-existing-key-fails-name-validation-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

_STACK_DONE = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_ROLLBACK_FAILED",
})


def _template(key_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Key": {"Type": "AWS::EC2::KeyPair", "Properties": {
            "KeyName": key_name, "KeyType": "ed25519",
        }}},
        "Outputs": {"KeyId": {"Value": {"Fn::GetAtt": ["Key", "KeyPairId"]}}},
    })


def _key_teardown(ec2, name: str, *absent: str):
    """Delete key pair ``name``; only the ``absent`` codes mean it is already gone."""

    def undo() -> None:
        try:
            ec2.delete_key_pair(KeyName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return undo


def _stack_status(cf, stack_id: str) -> str:
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _wait_stack(cf, stack_id: str, done, budget_s: float) -> str:
    """Poll the stack every 2 s until its status is in ``done``; raise past the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        status = _stack_status(cf, stack_id)
        if status in done:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cf, holder: dict) -> None:
    """Delete the stack by id to DELETE_COMPLETE; a stack never accepted needs nothing."""
    stack_id = holder.get("id")
    if stack_id is None:
        return
    status = _stack_status(cf, stack_id)
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("REVIEW_IN_PROGRESS",
                                                          "DELETE_IN_PROGRESS"):
        _wait_stack(cf, stack_id, _STACK_DONE, 300.0)
    cf.delete_stack(StackName=stack_id)
    final = _wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, 300.0)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _settled_change_set(cf, change_set_id: str, budget_s: float = 180.0) -> dict:
    """Poll DescribeChangeSet until CREATE_COMPLETE or FAILED."""
    deadline = time.monotonic() + budget_s
    while True:
        cs = cf.describe_change_set(ChangeSetName=change_set_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _propose(cf, stack_name: str, holder: dict, label: str, template: str) -> tuple:
    """CreateChangeSet of type CREATE on ``stack_name``; return (change set id, settled)."""
    resp = cf.create_change_set(
        StackName=stack_name, ChangeSetName=f"sim2real-{label}", ChangeSetType="CREATE",
        TemplateBody=template, Tags=[{"Key": "sim2real", "Value": stack_name}],
    )
    holder.setdefault("id", resp["StackId"])
    return resp["Id"], _settled_change_set(cf, resp["Id"])


def _validation_failures(cf, change_set_id: str) -> list:
    rows = []
    token = None
    while True:
        kw = {"ChangeSetName": change_set_id}
        if token:
            kw["NextToken"] = token
        page = cf.describe_events(**kw)
        rows += [
            (e.get("LogicalResourceId"), e.get("ResourceType"), e.get("ValidationName"),
             e.get("ValidationStatus"), e.get("ValidationFailureMode"), e.get("ValidationPath"))
            for e in page.get("OperationEvents", [])
            if e.get("EventType") == "VALIDATION_ERROR"
        ]
        token = page.get("NextToken")
        if not token:
            return sorted(rows)


def _until_key_refused(ec2, name: str, budget_s: float = 60.0) -> tuple:
    """Poll DescribeKeyPairs by name until it is refused; return (code, message)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ec2.describe_key_pairs(KeyNames=[name])
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"key pair still listed {budget_s:.0f}s after the stack delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CREATE change set whose AWS::EC2::KeyPair names a key EC2 already holds FAILS name validation.

    The held key is untouched; once it is deleted, the identical change set is created, executes, and
    EC2 serves the stack's key pair until the stack is deleted.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/validate-stack-deployments.html
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    held = ctx.unique_name("sim2real-xsvc-held-key-")
    free = ctx.unique_name("sim2real-xsvc-free-key-")

    existing = ec2.create_key_pair(
        KeyName=held, KeyType="ed25519",
        TagSpecifications=[{"ResourceType": "key-pair",
                            "Tags": [{"Key": "sim2real", "Value": held}]}],
    )
    ctx.on_cleanup(_key_teardown(ec2, held, "InvalidKeyPair.NotFound"))
    held_id = existing["KeyPairId"]

    # Positive control: the same template naming a free key passes validation.
    control_stack = ctx.unique_name("sim2real-xsvc-kpcs-ok-")
    control_holder: dict = {}
    ctx.on_cleanup(lambda: _drop_stack(cf, control_holder))
    control_cs, control = _propose(cf, control_stack, control_holder, "ok", _template(free))
    assert control["Status"] == "CREATE_COMPLETE", (
        f"a free key name must clear validation, got {control['Status']!r}")
    assert _validation_failures(cf, control_cs) == [], "a free key name raised validation errors"
    adds = [(c["ResourceChange"]["Action"], c["ResourceChange"]["ResourceType"])
            for c in control.get("Changes", [])]
    assert adds == [("Add", "AWS::EC2::KeyPair")], f"control change set changes: {adds!r}"

    # The one break: the key name is one EC2 already holds.
    stack = ctx.unique_name("sim2real-xsvc-kpcs-")
    holder: dict = {}
    ctx.on_cleanup(lambda: _drop_stack(cf, holder))
    refused_cs, refused = _propose(cf, stack, holder, "first", _template(held))
    assert refused["Status"] == "FAILED", (
        f"a held key name must fail the change set, got {refused['Status']!r}")
    failures = _validation_failures(cf, refused_cs)
    want = [("Key", "AWS::EC2::KeyPair", "NAME_CONFLICT_VALIDATION", "FAILED", "FAIL",
             "/Resources/Key")]
    assert failures == want, f"validation rows {failures!r}, expected {want!r}"
    assert _stack_status(cf, holder["id"]) == "REVIEW_IN_PROGRESS", "the stack left review"

    # The held key is the same key it was: nothing was replaced or created.
    keys = ec2.describe_key_pairs(KeyNames=[held])["KeyPairs"]
    assert [k["KeyPairId"] for k in keys] == [held_id], (
        f"held key changed: {len(keys)} key(s), id preserved={[k['KeyPairId'] for k in keys] == [held_id]}")

    # Restore: release the name, and the identical change set clears validation and deploys.
    ec2.delete_key_pair(KeyName=held)
    deadline = time.monotonic() + 60.0
    while ec2.describe_key_pairs(Filters=[{"Name": "key-name", "Values": [held]}])["KeyPairs"]:
        if time.monotonic() > deadline:
            raise AssertionError("the deleted key still lists after 60s")
        time.sleep(2)
    retry_cs, retry = _propose(cf, stack, holder, "second", _template(held))
    assert retry["Status"] == "CREATE_COMPLETE", (
        f"a released key name must clear validation, got {retry['Status']!r}")
    cf.execute_change_set(ChangeSetName=retry_cs)
    status = _wait_stack(cf, holder["id"], _STACK_DONE, 300.0)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cf.describe_stacks(StackName=holder["id"])["Stacks"][0]["Outputs"]}
    made = ec2.describe_key_pairs(KeyNames=[held])["KeyPairs"]
    assert [(k["KeyName"], k["KeyPairId"], k["KeyType"]) for k in made] == [
        (held, outputs["KeyId"], "ed25519")], (
        f"EC2 key pair {[(k['KeyName'] == held, k['KeyType']) for k in made]!r} vs stack output")
    assert outputs["KeyId"] != held_id, "the stack's key reuses the deleted key's id"

    _drop_stack(cf, holder)
    got = _until_key_refused(ec2, held)
    want_gone = ("InvalidKeyPair.NotFound", f"The key pair '{held}' does not exist")
    assert got == want_gone, f"after the stack delete: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

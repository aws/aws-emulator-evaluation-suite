"""deploy-cfn-efs-encrypted-change-replaces-the-file-system."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-efs-encrypted-change-replaces-the-file-system"
GROUP = "deploy"
SERVICES = ["cloudformation", "efs"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with _refusal; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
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
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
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


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


# ---- Check-specific ----

_KMS_KEY_ARN = re.compile(r"^arn:[a-z-]+:kms:(?P<region>[a-z0-9-]+):(?P<account>\d{12}):key/[0-9a-f-]+$")
_FS_ID = re.compile(r"fs-[0-9a-f]{8,40}")


def _cfn_arn(ctx, kind, name):
    """The shape of a CloudFormation ``kind`` (stack or changeSet) ARN named ``name`` here."""
    return re.compile(
        rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
        rf"{kind}/{re.escape(name)}/[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}"
    )


def _template(label, encrypted):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Store": {"Type": "AWS::EFS::FileSystem", "Properties": {
            "Encrypted": encrypted,
            "FileSystemTags": [{"Key": "Name", "Value": label}],
        }}},
        "Outputs": {"StoreId": {"Value": {"Ref": "Store"}}},
    })


def _wait_change_set(cf, change_set_id, timeout_s=180.0):
    deadline = time.monotonic() + timeout_s
    while True:
        described = cf.describe_change_set(ChangeSetName=change_set_id)
        if described["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {described['Status']!r} after {timeout_s:.0f}s")
        time.sleep(2)


def _describe(efs, fs_id):
    return efs.describe_file_systems(FileSystemId=fs_id)["FileSystems"][0]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Encrypted is create-only on AWS::EFS::FileSystem: the change set marks the change as a
    replacement, and the update yields a new encrypted file system while the old one is deleted.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-efs-filesystem.html
    """
    cf = ctx.client("cloudformation")
    efs = ctx.client("efs")
    stack = ctx.unique_name("sim2real-cfnefs-enc-")

    stack_id = create_stack(ctx, cf, stack, _template(stack, False))
    assert _cfn_arn(ctx, "stack", stack).fullmatch(stack_id), "CreateStack StackId is not this stack's ARN"
    status = wait_stack(cf, stack_id, timeout_s=420.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    old_id = stack_outputs(cf, stack_id)["StoreId"]
    assert _FS_ID.fullmatch(old_id), f"StoreId output is not a file system id: {len(old_id)} chars"
    before = _describe(efs, old_id)
    assert (before["Encrypted"], before["LifeCycleState"]) == (False, "available"), (
        f"original file system reads Encrypted={before['Encrypted']!r} {before['LifeCycleState']!r}"
    )

    change_set_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName="sim2real-encrypt", ChangeSetType="UPDATE",
        TemplateBody=_template(stack, True),
    )["Id"]
    assert _cfn_arn(ctx, "changeSet", "sim2real-encrypt").fullmatch(change_set_id), (
        "CreateChangeSet Id is not this change set's ARN"
    )
    described = _wait_change_set(cf, change_set_id)
    assert described["Status"] == "CREATE_COMPLETE", f"change set ended {described['Status']!r}"
    changes = [c["ResourceChange"] for c in described["Changes"]]
    summary = [(c["LogicalResourceId"], c["Action"], c.get("Replacement")) for c in changes]
    assert summary == [("Store", "Modify", "True")], f"change set lists {summary!r}"
    details = [(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
               for d in changes[0]["Details"]]
    assert ("Encrypted", "Always") in details, f"change set details {details!r}"

    cf.execute_change_set(ChangeSetName=change_set_id)
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Store')!r}"
    )
    new_id = stack_outputs(cf, stack_id)["StoreId"]
    assert _FS_ID.fullmatch(new_id), f"StoreId output is not a file system id: {len(new_id)} chars"
    assert new_id != old_id, "the Encrypted change kept the same file system id"

    after = _describe(efs, new_id)
    key = _KMS_KEY_ARN.match(after.get("KmsKeyId", ""))
    assert after["Encrypted"] is True and key is not None, (
        f"replacement reads Encrypted={after['Encrypted']!r} with key shaped {bool(key)!r}"
    )
    assert (key["region"], key["account"]) == (ctx.region, ctx.account), (
        "the replacement's key is not in this account and Region"
    )
    tags_now = {t["Key"]: t["Value"] for t in after["Tags"]}
    assert tags_now.get("Name") == stack, f"replacement Name tag {tags_now.get('Name')!r}"

    # The replaced file system is removed by the update's cleanup phase.
    until_raises(lambda: _describe(efs, old_id), timeout_s=240.0)
    gone = _refusal(lambda: _describe(efs, old_id))
    want = ("FileSystemNotFound", f"File system '{old_id}' does not exist.")
    assert gone == want, f"read of the deleted file system answered {gone!r}, expected {want!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: _describe(efs, new_id), timeout_s=240.0)
    gone = _refusal(lambda: _describe(efs, new_id))
    want = ("FileSystemNotFound", f"File system '{new_id}' does not exist.")
    assert gone == want, f"read of the deleted file system answered {gone!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

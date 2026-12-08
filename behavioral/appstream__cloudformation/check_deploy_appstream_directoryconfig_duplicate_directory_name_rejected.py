"""deploy-appstream-directoryconfig-duplicate-directory-name-rejected."""
from __future__ import annotations

import json
import re
import secrets
import time

from behavioral_harness import tags

CHECK = "deploy-appstream-directoryconfig-duplicate-directory-name-rejected"
GROUP = "deploy"
SERVICES = ["appstream", "cloudformation"]

# ---- CloudFormation helpers ----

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


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


# ---- Check-specific: the template, then run(). ----

_JOINER = "EXAMPLECORP\\stream-joiner"


def _template(directory, ou):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"JoinPassword": {"Type": "String", "NoEcho": True}},
        "Resources": {"Config": {"Type": "AWS::AppStream::DirectoryConfig", "Properties": {
            "DirectoryName": directory,
            "OrganizationalUnitDistinguishedNames": [ou],
            "ServiceAccountCredentials": {"AccountName": _JOINER,
                                          "AccountPassword": {"Ref": "JoinPassword"}},
        }}},
    })


def _ous(appstream, directory):
    configs = appstream.describe_directory_configs(DirectoryNames=[directory])["DirectoryConfigs"]
    assert len(configs) == 1, f"expected one config for the directory, got {len(configs)}"
    return configs[0]["OrganizationalUnitDistinguishedNames"], configs[0]["CreatedTime"]


def _deploy(ctx, cf, prefix, directory, ou):
    params = [{"ParameterKey": "JoinPassword",
               "ParameterValue": secrets.token_urlsafe(18) + "Aa1!"}]
    stack_id = create_stack(ctx, cf, ctx.unique_name(prefix), _template(directory, ou),
                            Parameters=params)
    return stack_id, wait_stack(cf, stack_id)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CloudFormation DirectoryConfig for a directory name already configured is refused.

    The stack rolls back and the existing config keeps its OUs, while the same template naming a
    free directory deploys.
    """
    cf = ctx.client("cloudformation")
    appstream = ctx.client("appstream")
    held = f"{ctx.unique_name('sim2real-xsvc-asdd-')}.example.com"
    free = f"{ctx.unique_name('sim2real-xsvc-asdd-')}.example.com"
    first_ou = "OU=Kiosks,DC=corp,DC=example,DC=com"
    second_ou = "OU=Labs,DC=corp,DC=example,DC=com"

    holder_id, status = _deploy(ctx, cf, "sim2real-xsvc-asdd-holder-", held, first_ou)
    assert status == "CREATE_COMPLETE", (
        f"holder stack ended {status!r}: {decisive_rows(stack_events(cf, holder_id))!r}"
    )
    before = _ous(appstream, held)
    assert before[0] == [first_ou], f"holder config OUs {before[0]!r}"

    # Positive control: the identical template, only the directory name is one nobody holds.
    control_id, status = _deploy(ctx, cf, "sim2real-xsvc-asdd-control-", free, second_ou)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, control_id))!r}"
    )
    assert _ous(appstream, free)[0] == [second_ou], "control config does not carry its OU"

    dup_id, status = _deploy(ctx, cf, "sim2real-xsvc-asdd-dup-", held, second_ou)
    assert status == "ROLLBACK_COMPLETE", f"duplicate stack ended {status!r}"
    # CloudFormation reads the type's primary identifier before creating and refuses the conflict.
    rows = [r[:4] + (masked(r[4], ctx.account, held),) + r[5:] for r in validation_rows(cf, dup_id)]
    want = [("Config", "NAME_CONFLICT_VALIDATION", "FAILED", "FAIL",
             "Resource of type 'AWS::AppStream::DirectoryConfig' with identifier '<name>' "
             "already exists.", "/Resources/Config")]
    assert rows == want, f"validation rows {rows!r}, expected {want!r}"
    created = [e for e in decisive_rows(stack_events(cf, dup_id), "Config")
               if e[1] == "CREATE_COMPLETE"]
    assert created == [], f"the duplicate config reached {created!r}"

    # The refusal changed nothing: the holder's config is the same one, OUs untouched.
    after = _ous(appstream, held)
    assert after == before, f"holder config moved from {before!r} to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

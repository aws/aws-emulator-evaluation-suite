"""deploy-appstream-directoryconfig-round-trip-ou-update-in-place-and-delete."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-appstream-directoryconfig-round-trip-ou-update-in-place-and-delete"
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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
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
    """CreateStack tagged sim2real=<name>, its delete registered before the call."""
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


def expect_error(fn, code, message, undo=None, mask=None):
    """Assert ``fn()`` raises exactly ``(code, message)``, each ``mask`` key shown as its value.

    Masking keeps run-specific names and the account out of the expected text; a success raises.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for value in sorted(mask or {}, key=len, reverse=True):
            text = text.replace(value, mask[value])
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_SERVICE_ACCOUNT = "EXAMPLECORP\\appstream-joiner"


def _template(directory, ous):
    """A DirectoryConfig whose service-account password arrives as a NoEcho parameter."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"JoinPassword": {"Type": "String", "NoEcho": True}},
        "Resources": {"Directory": {"Type": "AWS::AppStream::DirectoryConfig", "Properties": {
            "DirectoryName": directory,
            "OrganizationalUnitDistinguishedNames": ous,
            "ServiceAccountCredentials": {
                "AccountName": _SERVICE_ACCOUNT,
                "AccountPassword": {"Ref": "JoinPassword"},
            },
        }}},
        "Outputs": {"DirectoryRef": {"Value": {"Ref": "Directory"}}},
    })


def _all_directory_names(appstream):
    """Every DirectoryName DescribeDirectoryConfigs lists, following NextToken to the end."""
    names, kwargs = [], {}
    while True:
        page = appstream.describe_directory_configs(**kwargs)
        names += [c["DirectoryName"] for c in page["DirectoryConfigs"]]
        if not page.get("NextToken"):
            return names
        kwargs = {"NextToken": page["NextToken"]}


def _read(appstream, directory):
    configs = appstream.describe_directory_configs(DirectoryNames=[directory])["DirectoryConfigs"]
    assert len(configs) == 1, f"expected one config for the directory, got {len(configs)}"
    return configs[0]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation DirectoryConfig reads back through AppStream with its OUs and account.

    Changing only the OU list updates the same config in place, and deleting the stack removes it.
    """
    cf = ctx.client("cloudformation")
    appstream = ctx.client("appstream")
    stack = ctx.unique_name("sim2real-xsvc-asdc-")
    directory = f"{ctx.unique_name('sim2real-xsvc-asdc-')}.example.com"
    first_ous = ["OU=Streaming,DC=corp,DC=example,DC=com"]
    second_ous = ["OU=Streaming,DC=corp,DC=example,DC=com", "OU=Builders,DC=corp,DC=example,DC=com"]
    params = [{"ParameterKey": "JoinPassword", "ParameterValue": secrets.token_urlsafe(18) + "Aa1!"}]

    stack_id = create_stack(ctx, cf, stack, _template(directory, first_ous), Parameters=params)
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    assert out["DirectoryRef"] == directory, f"Ref {out['DirectoryRef']!r} != {directory!r}"

    # Ref against the unfiltered, paginated listing, then the properties through a read by name.
    listed = until(lambda: _all_directory_names(appstream), lambda names: directory in names)
    assert listed.count(directory) == 1, f"directory listed {listed.count(directory)} times"
    config = _read(appstream, directory)
    got = (config["DirectoryName"], sorted(config["OrganizationalUnitDistinguishedNames"]),
           config["ServiceAccountCredentials"])
    want = (directory, first_ous, {"AccountName": _SERVICE_ACCOUNT})
    assert got == want, f"DirectoryConfig reads {got!r}, expected {want!r} (no password echoed)"
    created = config["CreatedTime"]

    # OrganizationalUnitDistinguishedNames updates without replacement: the same config, new OUs.
    # The OU list is a set to AppStream, which returns it in its own order.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(directory, second_ous),
                    Parameters=[{"ParameterKey": "JoinPassword", "UsePreviousValue": True}])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"OU update ended {status!r}"
    after = until(lambda: _read(appstream, directory),
                  lambda c: sorted(c["OrganizationalUnitDistinguishedNames"]) == sorted(second_ous))
    assert after["CreatedTime"] == created, (
        f"CreatedTime moved from {created!r} to {after['CreatedTime']!r}: the config was replaced"
    )
    assert after["ServiceAccountCredentials"] == {"AccountName": _SERVICE_ACCOUNT}, (
        f"service account after update {after['ServiceAccountCredentials']!r}"
    )

    delete_stack(cf, stack_id)
    gone = ("ResourceNotFoundException",
            "Directory config with directory name <directory> was not found.")
    until_raises(lambda: appstream.describe_directory_configs(DirectoryNames=[directory]))
    expect_error(lambda: appstream.describe_directory_configs(DirectoryNames=[directory]), *gone,
                 mask={directory: "<directory>"})
    assert directory not in _all_directory_names(appstream), "deleted directory config still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

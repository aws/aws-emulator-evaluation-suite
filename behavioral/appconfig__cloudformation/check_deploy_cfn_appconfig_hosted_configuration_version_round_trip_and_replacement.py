"""deploy-cfn-appconfig-hosted-configuration-version-round-trip-and-replacement."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-appconfig-hosted-configuration-version-round-trip-and-replacement"
GROUP = "deploy"
SERVICES = ["appconfig", "cloudformation"]

# ---- CloudFormation helpers ----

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


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Template and run() ----

_FIRST = "retries = 3\ntimeout_ms = 250\n"
_SECOND = "retries = 5\ntimeout_ms = 900\n"


def _template(app, profile, content, label):
    """An application, a freeform hosted profile and one hosted version of ``content``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "App": {"Type": "AWS::AppConfig::Application", "Properties": {"Name": app}},
            "Settings": {"Type": "AWS::AppConfig::ConfigurationProfile", "Properties": {
                "ApplicationId": {"Ref": "App"}, "Name": profile, "LocationUri": "hosted",
                "Type": "AWS.Freeform"}},
            "Doc": {"Type": "AWS::AppConfig::HostedConfigurationVersion", "Properties": {
                "ApplicationId": {"Ref": "App"}, "ConfigurationProfileId": {"Ref": "Settings"},
                "Content": content, "ContentType": "application/toml",
                "Description": f"client settings {label}", "VersionLabel": label}},
        },
        "Outputs": {
            "AppId": {"Value": {"Ref": "App"}},
            "ProfileId": {"Value": {"Ref": "Settings"}},
            "DocRef": {"Value": {"Ref": "Doc"}},
            "DocVersion": {"Value": {"Fn::GetAtt": ["Doc", "VersionNumber"]}},
        },
    })


def _versions(appconfig, app_id, profile_id):
    rows = paginate(appconfig, "list_hosted_configuration_versions", "Items",
                    ApplicationId=app_id, ConfigurationProfileId=profile_id)
    return [(r["VersionNumber"], r.get("VersionLabel"), r.get("Description"), r.get("ContentType"))
            for r in rows]


def _read(appconfig, app_id, profile_id, number):
    got = appconfig.get_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=number)
    return {"VersionNumber": got["VersionNumber"], "Content": got["Content"].read(),
            "ContentType": got.get("ContentType"), "Description": got.get("Description"),
            "VersionLabel": got.get("VersionLabel")}


def _version_gone(app_id, profile_id, number, account):
    """The (code, message) AppConfig answers for a hosted version that does not exist."""
    return ("ResourceNotFoundException",
            f"Hosted Configuration Version with Application Id {app_id}, Configuration Profile"
            f" Id {profile_id}, and Version {number} could not be found for account {account}")


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation hosted configuration version reads back byte for byte through AppConfig.

    Changing its content replaces it: a new version number is listed and the old one is not found
    while the profile still answers; deleting the stack makes the new version's read not found.
    """
    cf = ctx.client("cloudformation")
    appconfig = ctx.client("appconfig")
    stack = ctx.unique_name("sim2real-cfnhcv-")
    app = ctx.unique_name("sim2real-cfnhcv-app-")
    profile = ctx.unique_name("sim2real-cfnhcv-profile-")

    stack_id = create_stack(ctx, cf, stack, _template(app, profile, _FIRST, "alpha"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    app_id, profile_id = out["AppId"], out["ProfileId"]
    # A fresh profile's first hosted version is number 1; Ref and GetAtt both name it.
    assert (out["DocRef"], out["DocVersion"]) == ("1", "1"), (
        f"Ref {out['DocRef']!r}, GetAtt VersionNumber {out['DocVersion']!r}"
    )
    listed = until(lambda: _versions(appconfig, app_id, profile_id), bool)
    assert listed == [(1, "alpha", "client settings alpha", "application/toml")], (
        f"ListHostedConfigurationVersions {listed!r}"
    )
    first = _read(appconfig, app_id, profile_id, 1)
    want = {"VersionNumber": 1, "Content": _FIRST.encode(), "ContentType": "application/toml",
            "Description": "client settings alpha", "VersionLabel": "alpha"}
    assert first == want, f"GetHostedConfigurationVersion {first!r}, expected {want!r}"

    # Content is create-only: the update creates version 2, then deletes version 1.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(app, profile, _SECOND, "beta"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"replacing update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))[-6:]!r}"
    )
    out = stack_outputs(cf, stack_id)
    assert (out["DocRef"], out["DocVersion"]) == ("2", "2"), (
        f"after replacement Ref {out['DocRef']!r}, GetAtt {out['DocVersion']!r}"
    )
    listed = until(lambda: _versions(appconfig, app_id, profile_id), lambda v: len(v) == 1)
    assert listed == [(2, "beta", "client settings beta", "application/toml")], (
        f"after replacement ListHostedConfigurationVersions {listed!r}"
    )
    second = _read(appconfig, app_id, profile_id, 2)
    assert second["Content"] == _SECOND.encode(), f"version 2 content {second['Content']!r}"
    old_gone = _version_gone(app_id, profile_id, 1, ctx.account)
    expect_error(lambda: _read(appconfig, app_id, profile_id, 1), *old_gone)
    kept = appconfig.get_configuration_profile(
        ApplicationId=app_id, ConfigurationProfileId=profile_id)
    assert kept["Name"] == profile, f"profile read after replacement {kept!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: appconfig.get_application(ApplicationId=app_id))
    new_gone = _version_gone(app_id, profile_id, 2, ctx.account)
    expect_error(lambda: _read(appconfig, app_id, profile_id, 2), *new_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

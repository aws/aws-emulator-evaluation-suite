"""deploy-cfn-appconfig-hosted-feature-flags-version-with-non-boolean-enabled-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-appconfig-hosted-feature-flags-version-with-non-boolean-enabled-rejected"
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
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


# ---- Template and run() ----

def _flags(enabled):
    """A feature-flag document whose single flag's ``enabled`` value is ``enabled``."""
    return json.dumps({"version": "1", "flags": {"dark_mode": {"name": "Dark mode"}},
                       "values": {"dark_mode": {"enabled": enabled}}})


def _profile_template(app, profile):
    """An application and a hosted feature-flag profile holding one valid version."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Owner": {"Type": "AWS::AppConfig::Application", "Properties": {"Name": app}},
            "Switches": {"Type": "AWS::AppConfig::ConfigurationProfile", "Properties": {
                "ApplicationId": {"Ref": "Owner"}, "Name": profile, "LocationUri": "hosted",
                "Type": "AWS.AppConfig.FeatureFlags"}},
            "Valid": {"Type": "AWS::AppConfig::HostedConfigurationVersion", "Properties": {
                "ApplicationId": {"Ref": "Owner"}, "ConfigurationProfileId": {"Ref": "Switches"},
                "Content": _flags(True), "ContentType": "application/json"}},
        },
        "Outputs": {"OwnerId": {"Value": {"Ref": "Owner"}},
                    "SwitchesId": {"Value": {"Ref": "Switches"}},
                    "ValidVersion": {"Value": {"Ref": "Valid"}}},
    })


def _version_template(app_id, profile_id, enabled):
    """One hosted version of the flag document, added to an existing profile."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Extra": {"Type": "AWS::AppConfig::HostedConfigurationVersion",
                                "Properties": {"ApplicationId": app_id,
                                               "ConfigurationProfileId": profile_id,
                                               "Content": _flags(enabled),
                                               "ContentType": "application/json"}}},
        "Outputs": {"ExtraVersion": {"Value": {"Ref": "Extra"}}},
    })


def _authored(doc):
    """``doc`` without the underscore-prefixed timestamps AppConfig adds to stored flag data."""
    if isinstance(doc, dict):
        return {k: _authored(v) for k, v in doc.items() if not k.startswith("_")}
    return doc


def _numbers(appconfig, app_id, profile_id):
    rows = paginate(appconfig, "list_hosted_configuration_versions", "Items",
                    ApplicationId=app_id, ConfigurationProfileId=profile_id)
    return sorted(r["VersionNumber"] for r in rows)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation hosted feature-flag version whose enabled value is a string fails to create.

    AppConfig's flag validation refuses it and the profile lists no new version, while the same
    template with a boolean adds the profile's next version.
    """
    cf = ctx.client("cloudformation")
    appconfig = ctx.client("appconfig")
    app = ctx.unique_name("sim2real-cfnffv-app-")
    profile = ctx.unique_name("sim2real-cfnffv-profile-")

    base_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnffv-base-"),
                           _profile_template(app, profile))
    status = wait_stack(cf, base_id)
    assert status == "CREATE_COMPLETE", (
        f"profile stack ended {status!r}: {decisive_rows(stack_events(cf, base_id))!r}"
    )
    base = stack_outputs(cf, base_id)
    app_id, profile_id = base["OwnerId"], base["SwitchesId"]
    assert base["ValidVersion"] == "1", f"first version Ref {base['ValidVersion']!r}"

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnffv-bad-"),
                          _version_template(app_id, profile_id, "yes"))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"string-enabled version stack ended {status!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Extra")
    got = handler_reason(reason, ctx.account, app_id, profile_id)
    want = ("Error invoking extension AppConfig Feature Flags Helper: Invalid 'Content' data"
            " (Service: AppConfig, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
            "InvalidRequest")
    assert got == want, f"handler reason {got!r}, expected {want!r}"
    listed = _numbers(appconfig, app_id, profile_id)
    assert listed == [1], f"after the refused version the profile lists {listed!r}"

    # The legal neighbour: a boolean enabled value is accepted as version 2.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnffv-good-"),
                           _version_template(app_id, profile_id, False))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", f"boolean-enabled version stack ended {status!r}"
    assert stack_outputs(cf, good_id)["ExtraVersion"] == "2", "control version is not number 2"
    listed = until(lambda: _numbers(appconfig, app_id, profile_id), lambda v: len(v) == 2)
    assert listed == [1, 2], f"after the control version the profile lists {listed!r}"
    body = appconfig.get_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=2)["Content"].read()
    assert _authored(json.loads(body)) == json.loads(_flags(False)), f"version 2 content {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

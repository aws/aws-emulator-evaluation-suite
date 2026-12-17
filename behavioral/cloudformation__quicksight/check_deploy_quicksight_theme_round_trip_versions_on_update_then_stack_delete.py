"""deploy-quicksight-theme-round-trip-versions-on-update-then-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-quicksight-theme-round-trip-versions-on-update-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "quicksight"]

# CloudFormation helpers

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

    Grade the error afterwards; a success past the deadline fails.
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
    """CreateStack tagged sim2real=<name>, with its delete registered before the call.

    A stack AWS accepted is deleted even if the call raises.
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


def expect_absent_theme(fn, arn):
    """Assert ``fn()`` raises ResourceNotFoundException naming exactly ``arn``, graded with it masked."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), (err.get("Message") or "").replace(arn, "<theme-arn>"))
        want = ("ResourceNotFoundException", "Theme <theme-arn> is not found")
        assert got == want, f"expected {want!r}, got {got!r}"
        return
    raise AssertionError(f"expected ResourceNotFoundException but the read succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_QS_LIVE = frozenset({"ACCOUNT_CREATED", "ENABLED"})
_QS_ABSENT = frozenset({"UNSUBSCRIBED"})


def _qs_subscription_state(qs, account):
    """The account's QuickSight subscription status; an account never subscribed reads UNSUBSCRIBED."""
    try:
        info = qs.describe_account_subscription(AwsAccountId=account)["AccountInfo"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return "UNSUBSCRIBED"
    return info["AccountSubscriptionStatus"]


def _qs_await(qs, account, wanted, timeout_s):
    """Poll the subscription status until it is in ``wanted``, backing off from 2 s to 15 s."""
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    while True:
        state = _qs_subscription_state(qs, account)
        if state in wanted:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"QuickSight subscription still {state!r} after {timeout_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _qs_cancel(qs, account):
    """Turn off termination protection, cancel the subscription this check made, await UNSUBSCRIBED."""
    state = _qs_await(qs, account, _QS_LIVE | _QS_ABSENT | {"ACCOUNT_CREATION_FAILED",
                                                            "UNSUBSCRIBE_IN_PROGRESS"}, 300.0)
    if state in _QS_ABSENT:
        return
    if state in _QS_LIVE:
        qs.update_account_settings(AwsAccountId=account, DefaultNamespace="default",
                                   TerminationProtectionEnabled=False)
    if state != "UNSUBSCRIBE_IN_PROGRESS":
        qs.delete_account_subscription(AwsAccountId=account)
    _qs_await(qs, account, _QS_ABSENT, 600.0)


def _qs_subscribe_if_absent(ctx, qs):
    """Use the account's QuickSight subscription, or make one (cancelled in teardown) when it has none.

    Returns True only when this check made the subscription.
    """
    account = ctx.account
    state = _qs_subscription_state(qs, account)
    if state == "UNSUBSCRIBE_IN_PROGRESS":
        state = _qs_await(qs, account, _QS_ABSENT, 600.0)
    if state not in _QS_ABSENT:
        # A subscription someone else made, live or still being created: used, never cancelled.
        _qs_await(qs, account, _QS_LIVE, 300.0)
        return False
    # A cancelled subscription's account name stays reserved, so every run picks a fresh one.
    qs.create_account_subscription(
        AwsAccountId=account,
        AccountName=ctx.unique_name("sim2real-xsvc-cfnqs-"),
        NotificationEmail="quicksight-owner@example.net",
        AuthenticationMethod="IAM_ONLY",
        Edition="ENTERPRISE",
    )
    ctx.on_cleanup(lambda: _qs_cancel(qs, account))
    state = _qs_await(qs, account, _QS_LIVE | {"ACCOUNT_CREATION_FAILED"}, 300.0)
    assert state in _QS_LIVE, f"QuickSight subscription ended {state!r}"
    return True


def _failures(events):
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason")) for e in events
            if e["ResourceStatus"].endswith("_FAILED")]


def _palette(first):
    return {
        "Colors": [first, "#2A6F97", "#61A5C2", "#A9D6E5", "#014F86", "#468FAF", "#89C2D9",
                   "#012A4A"],
        "MinMaxGradient": ["#F1F5F9", "#0F172A"],
        "EmptyFillColor": "#EEEEEE",
    }


def _template(theme_id, name, first_color, note):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Theme": {"Type": "AWS::QuickSight::Theme", "Properties": {
            "AwsAccountId": {"Ref": "AWS::AccountId"},
            "ThemeId": theme_id,
            "Name": name,
            "BaseThemeId": "SEASIDE",
            "VersionDescription": note,
            "Configuration": {"DataColorPalette": _palette(first_color)},
            "Tags": [{"Key": "sim2real-theme", "Value": theme_id}],
        }}},
        "Outputs": {
            "ThemeRef": {"Value": {"Ref": "Theme"}},
            "ThemeArn": {"Value": {"Fn::GetAtt": ["Theme", "Arn"]}},
            "ThemeType": {"Value": {"Fn::GetAtt": ["Theme", "Type"]}},
        },
    })


def _version_view(version):
    palette = version.get("Configuration", {}).get("DataColorPalette", {})
    return {
        "VersionNumber": version.get("VersionNumber"),
        "BaseThemeId": version.get("BaseThemeId"),
        "Description": version.get("Description"),
        "Status": version.get("Status"),
        "DataColorPalette": {k: palette.get(k) for k in ("Colors", "MinMaxGradient",
                                                          "EmptyFillColor")},
    }


def _custom_theme_ids(qs, account):
    return {t["ThemeId"]: t["Arn"]
            for t in paginate(qs, "list_themes", "ThemeSummaryList", AwsAccountId=account,
                              Type="CUSTOM")}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation QuickSight theme reads back through QuickSight, versions on update, then goes.

    Name, base theme, palette, version note and tags match; an update adds version 2 and keeps
    version 1; deleting the stack removes the theme from DescribeTheme and ListThemes.
    """
    cf = ctx.client("cloudformation")
    qs = ctx.client("quicksight")
    _qs_subscribe_if_absent(ctx, qs)
    stack = ctx.unique_name("sim2real-xsvc-cfnqs-theme-")
    theme_id = ctx.unique_name("sim2real-xsvc-theme-")

    stack_id = create_stack(ctx, cf, stack,
                            _template(theme_id, f"{theme_id}-first", "#1B4965", "palette one"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {_failures(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:quicksight:{ctx.region}:{ctx.account}:theme/{theme_id}"

    listed = until(lambda: _custom_theme_ids(qs, ctx.account), lambda ids: theme_id in ids)
    assert listed[theme_id] == arn, f"ListThemes Arn {listed[theme_id]!r}, expected {arn!r}"
    # The Ref is the primary identifier, ThemeId then AwsAccountId, joined with "|".
    ref = f"{theme_id}|{ctx.account}"
    assert out["ThemeRef"] == ref, f"Ref {out['ThemeRef']!r}, expected {ref!r}"
    assert (out["ThemeArn"], out["ThemeType"]) == (arn, "CUSTOM"), (
        f"GetAtt Arn/Type {out['ThemeArn']!r}/{out['ThemeType']!r}, expected {arn!r}/'CUSTOM'"
    )

    theme = qs.describe_theme(AwsAccountId=ctx.account, ThemeId=theme_id)["Theme"]
    got = {k: theme.get(k) for k in ("ThemeId", "Arn", "Name", "Type")}
    want = {"ThemeId": theme_id, "Arn": arn, "Name": f"{theme_id}-first", "Type": "CUSTOM"}
    assert got == want, f"DescribeTheme {got!r}, expected {want!r}"
    first = _version_view(theme["Version"])
    want_first = {"VersionNumber": 1, "BaseThemeId": "SEASIDE", "Description": "palette one",
                  "Status": "CREATION_SUCCESSFUL", "DataColorPalette": _palette("#1B4965")}
    assert first == want_first, f"version 1 reads {first!r}, expected {want_first!r}"
    theme_tags = {t["Key"]: t["Value"] for t in
                  qs.list_tags_for_resource(ResourceArn=arn).get("Tags", [])}
    assert theme_tags == {"sim2real": stack, "sim2real-theme": theme_id}, f"tags {theme_tags!r}"

    # An update publishes a new version of the same theme; the earlier version stays readable.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(theme_id, f"{theme_id}-second", "#7F1D1D", "palette two"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"update ended {status!r}"
    after = qs.describe_theme(AwsAccountId=ctx.account, ThemeId=theme_id)["Theme"]
    second = _version_view(after["Version"])
    want_second = {"VersionNumber": 2, "BaseThemeId": "SEASIDE", "Description": "palette two",
                   "Status": "CREATION_SUCCESSFUL", "DataColorPalette": _palette("#7F1D1D")}
    assert (after["Name"], after["CreatedTime"], second) == (
        f"{theme_id}-second", theme["CreatedTime"], want_second
    ), f"after update: {after['Name']!r}, {after['CreatedTime']!r}, {second!r}"
    kept = qs.describe_theme(AwsAccountId=ctx.account, ThemeId=theme_id, VersionNumber=1)["Theme"]
    assert _version_view(kept["Version"]) == want_first, (
        f"version 1 after the update reads {_version_view(kept['Version'])!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: qs.describe_theme(AwsAccountId=ctx.account, ThemeId=theme_id))
    expect_absent_theme(lambda: qs.describe_theme(AwsAccountId=ctx.account, ThemeId=theme_id), arn)
    remaining = until(lambda: _custom_theme_ids(qs, ctx.account), lambda ids: theme_id not in ids)
    assert theme_id not in remaining, f"ListThemes still lists the deleted theme {theme_id!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

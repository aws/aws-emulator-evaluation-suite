"""deploy-quicksight-theme-palette-below-eight-colors-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-quicksight-theme-palette-below-eight-colors-rejected"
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


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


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


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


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


_EIGHT = ["#264653", "#2A9D8F", "#8AB17D", "#E9C46A", "#F4A261", "#E76F51", "#6D597A",
          "#B56576"]
_TOO_FEW = (
    "Invalid request provided: Configuration.DataColorPalette: "
    "[Colors size needs to be in the range between 8 and 20] "
    "(Service: QuickSight, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _template(theme_id, colors):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Palette": {"Type": "AWS::QuickSight::Theme", "Properties": {
            "AwsAccountId": {"Ref": "AWS::AccountId"},
            "ThemeId": theme_id,
            "Name": f"{theme_id} palette",
            "BaseThemeId": "MIDNIGHT",
            "Configuration": {"DataColorPalette": {"Colors": colors}},
        }}},
    })


def _listed_custom_themes(qs, account):
    return {t["ThemeId"] for t in paginate(qs, "list_themes", "ThemeSummaryList",
                                           AwsAccountId=account, Type="CUSTOM")}


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation QuickSight theme whose data palette holds 7 colors fails and rolls back.

    QuickSight's handler refuses fewer than 8 colors and no theme exists, while 8 colors deploy.
    """
    cf = ctx.client("cloudformation")
    qs = ctx.client("quicksight")
    _qs_subscribe_if_absent(ctx, qs)
    good_theme = ctx.unique_name("sim2real-xsvc-theme-ok-")
    bad_theme = ctx.unique_name("sim2real-xsvc-theme-short-")
    partition = None

    # Positive control: the same template with exactly the minimum of 8 colors.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-cfnqs-pal8-"),
                           _template(good_theme, _EIGHT))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", f"control stack ended {status!r}"
    partition = good_id.split(":")[1]
    version = qs.describe_theme(AwsAccountId=ctx.account, ThemeId=good_theme)["Theme"]["Version"]
    colors = version.get("Configuration", {}).get("DataColorPalette", {}).get("Colors")
    assert (version.get("Status"), colors) == ("CREATION_SUCCESSFUL", _EIGHT), (
        f"control theme reads {version.get('Status')!r} with colors {colors!r}"
    )

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-cfnqs-pal7-"),
                          _template(bad_theme, _EIGHT[:7]))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"rejected stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Palette")
    got = handler_reason(reason, ctx.account, bad_theme)
    assert got == _TOO_FEW, f"handler reason {got!r}, expected {_TOO_FEW!r}"

    # The handler refused the create, so no theme was ever made for a read to race.
    bad_arn = f"arn:{partition}:quicksight:{ctx.region}:{ctx.account}:theme/{bad_theme}"
    expect_absent_theme(lambda: qs.describe_theme(AwsAccountId=ctx.account, ThemeId=bad_theme),
                        bad_arn)
    listed = _listed_custom_themes(qs, ctx.account)
    assert bad_theme not in listed, f"ListThemes lists the refused theme {bad_theme!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""deploy-lightsail-instance-unknown-bundle-rejected-and-rolled-back."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lightsail-instance-unknown-bundle-rejected-and-rolled-back"
GROUP = "deploy"
SERVICES = ["cloudformation", "lightsail"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline, seconds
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


# ---- Check-specific: the template, then run(). ----

_BLUEPRINT = "amazon_linux_2023"
_UNKNOWN_BUNDLE = "unlisted_9_9"
_SSH_FROM = "203.0.113.0/24"  # documentation range: no real client can reach the instance
_REJECTED = (
    "The specified bundle does not exist or is deprecated in this region: unlisted_9_9 "
    "(Service: Lightsail, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "NotFound",
)


def _cheapest_bundle_id(lightsail):
    """The id of the cheapest active Linux bundle with a public IPv4 address, ties by id."""
    rows = [(b["price"], b["bundleId"]) for b in paginate(lightsail, "get_bundles", "bundles")
            if b.get("isActive") and "LINUX_UNIX" in b.get("supportedPlatforms", [])
            and b.get("publicIpv4AddressCount", 0) >= 1]
    assert rows, "GetBundles lists no active Linux bundle with a public IPv4 address"
    return min(rows)[1]


def _template(instance, key_pair, bundle_id):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Pair": {"Type": "AWS::Lightsail::KeyPair", "Properties": {"KeyPairName": key_pair}},
            "Host": {"Type": "AWS::Lightsail::Instance", "Properties": {
                "InstanceName": instance,
                "BlueprintId": _BLUEPRINT,
                "BundleId": bundle_id,
                "KeyPairName": {"Ref": "Pair"},
                "Networking": {"Ports": [{"FromPort": 22, "ToPort": 22, "Protocol": "tcp",
                                          "Cidrs": [_SSH_FROM]}]},
            }},
        },
    })


def _listed(lightsail, name):
    return [i["name"] for i in paginate(lightsail, "get_instances", "instances")
            if i["name"] == name]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Lightsail instance naming an unknown BundleId fails and rolls back.

    The handler refuses the bundle and Lightsail holds no instance or key pair for it, while the
    same template with a listed bundle deploys an instance of that bundle.
    """
    cf = ctx.client("cloudformation")
    lightsail = ctx.client("lightsail")
    good_host = ctx.unique_name("sim2real-cfnls-bb-good-")
    good_pair = ctx.unique_name("sim2real-cfnls-bb-goodk-")
    bad_host = ctx.unique_name("sim2real-cfnls-bb-bad-")
    bad_pair = ctx.unique_name("sim2real-cfnls-bb-badk-")
    bundle_id = _cheapest_bundle_id(lightsail)
    assert bundle_id != _UNKNOWN_BUNDLE, f"{_UNKNOWN_BUNDLE!r} is a listed bundle"

    # Positive control: the same template with a bundle GetBundles lists.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnls-bb-goodstack-"),
                           _template(good_host, good_pair, bundle_id))
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnls-bb-badstack-"),
                          _template(bad_host, bad_pair, _UNKNOWN_BUNDLE))

    status = wait_stack(cf, good_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    host = lightsail.get_instance(instanceName=good_host)["instance"]
    assert (host["bundleId"], host["blueprintId"]) == (bundle_id, _BLUEPRINT), (
        f"control instance (bundle, blueprint) {(host['bundleId'], host['blueprintId'])!r}"
    )

    status = wait_stack(cf, bad_id, timeout_s=900.0)
    assert status == "ROLLBACK_COMPLETE", (
        f"unknown-bundle stack ended {status!r}: {decisive_rows(stack_events(cf, bad_id))!r}"
    )
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Host")
    got = handler_reason(reason, ctx.account, bad_host, bad_pair)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # The reads below find the control stack's instance and key pair by name.
    listed = _listed(lightsail, good_host)
    assert listed == [good_host], f"control instance listed {len(listed)} time(s), expected once"
    pair = lightsail.get_key_pair(keyPairName=good_pair)["keyPair"]["name"]
    assert pair == good_pair, "GetKeyPair of the control key pair returned another name"

    # Nothing of the refused stack survives in Lightsail, by the names it would have used.
    assert _listed(lightsail, bad_host) == [], "the refused instance is listed"
    no_host = ("NotFoundException", f"The Instance does not exist: {bad_host}")
    expect_error(lambda: lightsail.get_instance(instanceName=bad_host), *no_host)
    no_pair = ("NotFoundException", f"The KeyPair does not exist: {bad_pair}")
    expect_error(lambda: lightsail.get_key_pair(keyPairName=bad_pair), *no_pair)

    # Delete both stacks and wait for the instance delete.
    delete_stack(cf, bad_id)
    delete_stack(cf, good_id)
    until_raises(lambda: lightsail.get_instance(instanceName=good_host), timeout_s=300.0)
    control_gone = ("NotFoundException", f"The Instance does not exist: {good_host}")
    expect_error(lambda: lightsail.get_instance(instanceName=good_host), *control_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

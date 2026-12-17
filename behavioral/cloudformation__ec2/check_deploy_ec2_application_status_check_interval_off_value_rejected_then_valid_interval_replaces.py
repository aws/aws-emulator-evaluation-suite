"""deploy-ec2-application-status-check-interval-off-value-rejected-then-valid-interval-replaces."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ec2-application-status-check-interval-off-value-rejected-then-valid-interval-replaces"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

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

_INTERVAL_REFUSED = (
    "InvalidParameterValue", "Invalid value '30' for parameter Interval. Must be equal to 60."
)


def _template(marker, interval=None):
    props = {
        "Protocol": "http", "Port": 8080, "Path": "/ready",
        "Tags": [{"Key": "sim2real-asc", "Value": marker}],
    }
    if interval is not None:
        props["Interval"] = interval
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Asc": {"Type": "AWS::EC2::ApplicationStatusCheck", "Properties": props}},
        "Outputs": {
            "AscArn": {"Value": {"Ref": "Asc"}},
            "AscId": {"Value": {"Fn::GetAtt": ["Asc", "ApplicationStatusCheckId"]}},
        },
    })


def _marked(ec2, marker):
    """Every listed check, across all pages, whose sim2real-asc tag is ``marker``, by id."""
    found, kw = {}, {}
    while True:
        page = ec2.describe_application_status_checks(**kw)
        for asc in page.get("ApplicationStatusChecks", []):
            tag_map = {t["Key"]: t["Value"] for t in asc.get("Tags", [])}
            if tag_map.get("sim2real-asc") == marker:
                found[asc["ApplicationStatusCheckId"]] = asc
        if not page.get("NextToken"):
            return found
        kw = {"NextToken": page["NextToken"]}


def _by_id(ec2, asc_id):
    return ec2.describe_application_status_checks(
        ApplicationStatusCheckIds=[asc_id])["ApplicationStatusChecks"]


def _update(cf, stack_id, template):
    cf.update_stack(StackName=stack_id, TemplateBody=template)
    return wait_stack(cf, stack_id, timeout_s=420.0)


def _shape(asc):
    return {k: asc.get(k) for k in ("Protocol", "Port", "Path", "Interval", "IpScope")}


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """EC2 refuses Interval 30 with InvalidParameterValue, so a stack update to it rolls back to the
    same check; the create-only Interval set to 60 instead replaces it with a new check id.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-xsvc-ascint-")
    want = {"Protocol": "http", "Port": 8080, "Path": "/ready", "Interval": 60,
            "IpScope": "private"}

    stack_id = create_stack(ctx, cf, stack, _template(stack))
    shaped = re.fullmatch(
        rf"arn:(aws[a-z-]*):cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
        rf"stack/{re.escape(stack)}/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        stack_id)
    assert shaped, f"CreateStack StackId {stack_id!r}"
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    first = stack_outputs(cf, stack_id)
    asc_id = first["AscId"]
    assert re.fullmatch(r"asc-[0-9a-f]+", asc_id), f"GetAtt ApplicationStatusCheckId {asc_id!r}"
    partition = shaped[1]
    arn_base = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:application-status-check/"
    assert first["AscArn"] == arn_base + asc_id, f"Ref {first['AscArn']!r} for id {asc_id!r}"
    own = until(lambda: _marked(ec2, stack), bool)
    assert list(own) == [asc_id], f"checks tagged for this stack: {sorted(own)!r}"
    original = own[asc_id]
    assert _shape(original) == want, f"the created check reads {_shape(original)!r}"

    # The refusal itself, from EC2: one create with the off value, no stack involved.
    expect_error(
        lambda: ec2.create_application_status_check(
            Protocol="http", Port=8080, Path="/ready", Interval=30,
            TagSpecifications=[{"ResourceType": "application-status-check",
                                "Tags": [{"Key": "sim2real", "Value": stack}]}]),
        *_INTERVAL_REFUSED,
        undo=lambda r: ctx.on_cleanup(
            lambda i=r["ApplicationStatusCheck"]["ApplicationStatusCheckId"]:
            ec2.delete_application_status_check(ApplicationStatusCheckId=i)),
    )

    # The create-only change is a replacement, whose create EC2 refuses: the stack rolls back.
    status = _update(cf, stack_id, _template(stack, interval=30))
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"the Interval 30 update ended {status!r}"
    reason = failed_reason(stack_events(cf, stack_id), "Asc", "UPDATE_FAILED")
    got = handler_reason(reason, ctx.account, stack)
    assert got == (
        f"{_INTERVAL_REFUSED[1]} (Service: EC2; Operation: CreateApplicationStatusCheck; "
        f"Status Code: 400; Error Code: {_INTERVAL_REFUSED[0]}; Request ID: <id>)",
        "InvalidRequest",
    ), f"the replacement failed with {got!r}"
    assert stack_outputs(cf, stack_id)["AscId"] == asc_id, "the rollback changed the stack's check"
    kept = _marked(ec2, stack)
    assert list(kept) == [asc_id], f"after the rollback the stack's checks are {sorted(kept)!r}"
    assert (_shape(kept[asc_id]), kept[asc_id]["CreationTime"]) == (
        want, original["CreationTime"]), f"the kept check reads {kept[asc_id]!r}"

    # The legal neighbour: Interval 60 equals the default, yet setting it still replaces.
    status = _update(cf, stack_id, _template(stack, interval=60))
    assert status == "UPDATE_COMPLETE", (
        f"the Interval 60 update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    second = stack_outputs(cf, stack_id)
    new_id = second["AscId"]
    assert re.fullmatch(r"asc-[0-9a-f]+", new_id) and new_id != asc_id, (
        f"after the Interval 60 update the check id is {new_id!r}, the old one {asc_id!r}"
    )
    assert second["AscArn"] == arn_base + new_id, f"Ref {second['AscArn']!r} for id {new_id!r}"
    gone = until(lambda: _by_id(ec2, asc_id), lambda r: r == [])
    assert gone == [], f"the replaced check is still described: {gone!r}"
    now = until(lambda: _marked(ec2, stack), lambda m: list(m) == [new_id])
    assert _shape(now[new_id]) == want, f"the replacement reads {_shape(now[new_id])!r}"

    delete_stack(cf, stack_id)
    after = until(lambda: _by_id(ec2, new_id), lambda r: r == [])
    assert after == [], f"the stack's check is still described after the delete: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

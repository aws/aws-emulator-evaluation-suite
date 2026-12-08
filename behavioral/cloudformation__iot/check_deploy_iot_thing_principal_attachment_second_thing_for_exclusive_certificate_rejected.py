"""deploy-iot-thing-principal-attachment-second-thing-for-exclusive-certificate-rejected."""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "deploy-iot-thing-principal-attachment-second-thing-for-exclusive-certificate-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "iot"]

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


def is_subsequence(want, rows):
    """True when ``want`` occurs in ``rows`` in order (gaps allowed)."""
    it = iter(rows)
    return all(w in it for w in want)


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

_REFUSAL = (
    "Principal already has an exclusive Thing attached to it. Principal: {cert} "
    "Attached Exclusive Thing Name: <name> "
    "(Service: Iot, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)"
)
_THING_ABSENT = "Thing {account}:{thing} not found."


def _new_csr(cn):
    """A CSR for an RSA key that exists only for the lifetime of this call."""
    require_tools("openssl")
    with tempfile.TemporaryDirectory() as box:
        req = os.path.join(box, "c.csr")
        subprocess.run(
            ["openssl", "req", "-nodes", "-new", "-newkey", "rsa:2048", "-subj", f"/CN={cn}",
             "-keyout", os.path.join(box, "c.key"), "-out", req],
            check=True, capture_output=True, timeout=60,
        )
        with open(req) as fh:
            return fh.read()


def _two_bonds(first, second, csr, first_type):
    """One certificate attached to ``first`` with ``first_type``, then to ``second``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "First": {"Type": "AWS::IoT::Thing", "Properties": {"ThingName": first}},
            "Second": {"Type": "AWS::IoT::Thing", "Properties": {"ThingName": second}},
            "Key": {"Type": "AWS::IoT::Certificate", "Properties": {
                "CertificateSigningRequest": csr, "Status": "ACTIVE"}},
            "BondFirst": {"Type": "AWS::IoT::ThingPrincipalAttachment", "Properties": {
                "ThingName": {"Ref": "First"}, "Principal": {"Fn::GetAtt": ["Key", "Arn"]},
                "ThingPrincipalType": first_type}},
            "BondSecond": {"Type": "AWS::IoT::ThingPrincipalAttachment",
                           "DependsOn": ["BondFirst", "Second"], "Properties": {
                               "ThingName": {"Ref": "Second"},
                               "Principal": {"Fn::GetAtt": ["Key", "Arn"]}}},
        },
        "Outputs": {"KeyArn": {"Value": {"Fn::GetAtt": ["Key", "Arn"]}}},
    })


def _bound_things(iot, cert_arn):
    seen, kw = [], {"principal": cert_arn}
    while True:
        page = iot.list_principal_things_v2(**kw)
        seen += [(o["thingName"], o.get("thingPrincipalType"))
                 for o in page["principalThingObjects"]]
        if not page.get("nextToken"):
            return sorted(seen)
        kw["nextToken"] = page["nextToken"]


def _thing_principal_rows(iot, thing):
    seen, kw = [], {"thingName": thing}
    while True:
        page = iot.list_thing_principals_v2(**kw)
        seen += [o.get("thingPrincipalType") for o in page["thingPrincipalObjects"]]
        if not page.get("nextToken"):
            return sorted(seen)
        kw["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A second thing attachment of a certificate the stack attached EXCLUSIVE_THING fails and the
    stack rolls back; with the first attachment NON_EXCLUSIVE_THING both things hold it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-iot-thingprincipalattachment.html
    """
    cf = ctx.client("cloudformation")
    iot = ctx.client("iot")
    ok_a, ok_b = ctx.unique_name("sim2real-tpa2-oka-"), ctx.unique_name("sim2real-tpa2-okb-")
    no_a, no_b = ctx.unique_name("sim2real-tpa2-noa-"), ctx.unique_name("sim2real-tpa2-nob-")

    # Control: identical stack, the first attachment non-exclusive.
    ok_id = create_stack(ctx, cf, ctx.unique_name("sim2real-tpa2-ok-"),
                         _two_bonds(ok_a, ok_b, _new_csr(ctx.unique_name("sim2real-tpa2-okc-")),
                                    "NON_EXCLUSIVE_THING"))
    status = wait_stack(cf, ok_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, ok_id))!r}"
    )
    ok_cert = stack_outputs(cf, ok_id)["KeyArn"]
    both = until(lambda: _bound_things(iot, ok_cert), lambda r: len(r) == 2)
    assert both == sorted([(ok_a, "NON_EXCLUSIVE_THING"), (ok_b, "NON_EXCLUSIVE_THING")]), (
        f"control certificate is attached to {both!r}"
    )
    on_b = until(lambda: _thing_principal_rows(iot, ok_b), bool)
    assert on_b == ["NON_EXCLUSIVE_THING"], f"control second thing lists {on_b!r}"

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-tpa2-no-"),
                          _two_bonds(no_a, no_b, _new_csr(ctx.unique_name("sim2real-tpa2-noc-")),
                                     "EXCLUSIVE_THING"))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"stack with a second bond ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation rather than the handler: {rows!r}"
    events = stack_events(cf, bad_id)
    got = handler_reason(failed_reason(events, "BondSecond"), ctx.account, no_a, no_b)
    key_ids = {e["PhysicalResourceId"] for e in events
               if e["LogicalResourceId"] == "Key" and e["ResourceStatus"] == "CREATE_COMPLETE"}
    assert len(key_ids) == 1, f"expected one created certificate, saw {len(key_ids)}"
    partition = bad_id.split(":")[1]
    cert = f"arn:{partition}:iot:{ctx.region}:<account>:cert/{key_ids.pop()}"
    want = (_REFUSAL.format(cert=cert), "InvalidRequest")
    assert got == want, f"second-bond refusal {got!r}, expected {want!r}"
    order = decisive_rows(events, "BondFirst", "BondSecond", "Key")
    assert is_subsequence([("BondFirst", "CREATE_COMPLETE"), ("BondSecond", "CREATE_FAILED"),
                           ("BondFirst", "DELETE_COMPLETE"), ("Key", "DELETE_COMPLETE")],
                          order), f"rollback rows {order!r}"

    # Rolled back through IoT: neither thing of the refused stack exists any more.
    for thing in (no_a, no_b):
        expect_error(lambda t=thing: iot.describe_thing(thingName=t),
                     "ResourceNotFoundException", _THING_ABSENT.format(account=ctx.account, thing=thing))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

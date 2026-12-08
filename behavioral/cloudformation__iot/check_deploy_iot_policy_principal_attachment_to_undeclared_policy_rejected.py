"""deploy-iot-policy-principal-attachment-to-undeclared-policy-rejected."""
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

CHECK = "deploy-iot-policy-principal-attachment-to-undeclared-policy-rejected"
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

_SUBSCRIBE_ONLY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "iot:Subscribe",
                   "Resource": {"Fn::Sub": "arn:${AWS::Partition}:iot:${AWS::Region}:"
                                           "${AWS::AccountId}:topicfilter/sim2real/cmd/*"}}],
}
_REFUSED = (
    "Policy not found (Service: Iot, Status Code: 404, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _csr_pem(common_name):
    """A certificate signing request over a fresh key that never leaves this call."""
    require_tools("openssl")
    with tempfile.TemporaryDirectory() as scratch:
        req = os.path.join(scratch, "device.csr")
        subprocess.run(
            ["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-nodes", "-subj", f"/CN={common_name}", "-keyout", os.path.join(scratch, "d.key"),
             "-out", req],
            check=True, capture_output=True, timeout=60,
        )
        with open(req) as fh:
            return fh.read()


def _stack_body(declared_policy, attached_policy, csr):
    """A policy, a certificate and an attachment naming ``attached_policy`` (a Ref when equal)."""
    target = {"Ref": "Grantable"} if attached_policy == declared_policy else attached_policy
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Grantable": {"Type": "AWS::IoT::Policy", "Properties": {
                "PolicyName": declared_policy, "PolicyDocument": _SUBSCRIBE_ONLY}},
            "Device": {"Type": "AWS::IoT::Certificate", "Properties": {
                "CertificateSigningRequest": csr, "Status": "ACTIVE"}},
            "Binding": {"Type": "AWS::IoT::PolicyPrincipalAttachment",
                        "DependsOn": ["Grantable"], "Properties": {
                            "PolicyName": target,
                            "Principal": {"Fn::GetAtt": ["Device", "Arn"]}}},
        },
        "Outputs": {"DeviceArn": {"Value": {"Fn::GetAtt": ["Device", "Arn"]}}},
    })


def _attached_names(iot, cert_arn):
    names, kw = [], {"target": cert_arn}
    while True:
        page = iot.list_attached_policies(**kw)
        names += [p["policyName"] for p in page["policies"]]
        if not page.get("nextMarker"):
            return sorted(names)
        kw["marker"] = page["nextMarker"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """An attachment naming a policy that does not exist fails its create and rolls back, while
    the same stack attaching its own declared policy deploys and lists it on the certificate.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-iot-policyprincipalattachment.html
    """
    cf = ctx.client("cloudformation")
    iot = ctx.client("iot")
    good_policy = ctx.unique_name("sim2real-ppa-ok-pol-")
    bad_policy = ctx.unique_name("sim2real-ppa-bad-pol-")
    missing = ctx.unique_name("sim2real-ppa-absent-pol-")

    # Control: the attachment references the policy the stack declares.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-ppa-ok-"),
                           _stack_body(good_policy, good_policy,
                                       _csr_pem(ctx.unique_name("sim2real-ppa-okdev-"))))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    good_cert = stack_outputs(cf, good_id)["DeviceArn"]
    listed = until(lambda: _attached_names(iot, good_cert), bool)
    assert listed == [good_policy], f"control certificate lists policies {listed!r}"

    # Refused: only the attached policy name differs, and nothing by that name exists.
    expect_error(lambda: iot.get_policy(policyName=missing),
                 "ResourceNotFoundException", "Policy default version not found")
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-ppa-bad-"),
                          _stack_body(bad_policy, missing,
                                      _csr_pem(ctx.unique_name("sim2real-ppa-baddev-"))))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"stack attaching a missing policy ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation rather than the handler: {rows!r}"
    events = stack_events(cf, bad_id)
    got = handler_reason(failed_reason(events, "Binding"), ctx.account, missing)
    assert got == _REFUSED, f"attachment refusal {got!r}, expected {_REFUSED!r}"
    order = decisive_rows(events, "Grantable", "Device", "Binding")
    # The two rolled-back resources are independent, so only their order after the failure holds.
    for logical in ("Device", "Grantable"):
        assert is_subsequence([("Binding", "CREATE_FAILED"), (logical, "DELETE_COMPLETE")],
                              order), f"rollback rows {order!r} lack {logical} deleted after it"

    # Rollback removed the declared policy of the refused stack, and the missing one never appeared.
    expect_error(lambda: iot.get_policy(policyName=bad_policy),
                 "ResourceNotFoundException", "Policy default version not found")
    expect_error(lambda: iot.get_policy(policyName=missing),
                 "ResourceNotFoundException", "Policy default version not found")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""deploy-iot-thing-principal-attachment-exclusive-holds-the-certificate-until-dropped."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "deploy-iot-thing-principal-attachment-exclusive-holds-the-certificate-until-dropped"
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


# ---- Check-specific: the template, then run(). ----



def _signing_request(subject):
    """CSR text over a P-256 key generated in a temporary directory."""
    require_tools("openssl")
    with tempfile.TemporaryDirectory() as tmp:
        out_csr = os.path.join(tmp, "req.csr")
        subprocess.run(
            ["openssl", "req", "-new", "-nodes", "-newkey", "ec", "-pkeyopt",
             "ec_paramgen_curve:prime256v1", "-subj", f"/CN={subject}",
             "-keyout", os.path.join(tmp, "req.key"), "-out", out_csr],
            check=True, capture_output=True, timeout=60,
        )
        with open(out_csr) as fh:
            return fh.read()


def _doc(owner, spare, csr, bound):
    resources = {
        "Owner": {"Type": "AWS::IoT::Thing", "Properties": {"ThingName": owner}},
        "Spare": {"Type": "AWS::IoT::Thing", "Properties": {"ThingName": spare}},
        "Cred": {"Type": "AWS::IoT::Certificate", "Properties": {
            "CertificateSigningRequest": csr, "Status": "ACTIVE"}},
    }
    outputs = {"CredArn": {"Value": {"Fn::GetAtt": ["Cred", "Arn"]}}}
    if bound:
        resources["Bond"] = {"Type": "AWS::IoT::ThingPrincipalAttachment", "Properties": {
            "ThingName": {"Ref": "Owner"},
            "Principal": {"Fn::GetAtt": ["Cred", "Arn"]},
            "ThingPrincipalType": "EXCLUSIVE_THING",
        }}
        outputs["BondRef"] = {"Value": {"Ref": "Bond"}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _placeheld(err, **held):
    """``(code, message)`` with each value the run chose replaced by ``<its key>``.

    The message is then compared exactly; a value AWS left out leaves no placeholder and fails.
    """
    code, message = err
    for key, value in held.items():
        message = message.replace(value, f"<{key}>")
    return code, message


def _expect_gone(fn, code, message, held, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it is refused, then assert exactly ``(code, message)``.

    ``held`` maps each placeholder in ``message`` to the run-chosen value it stands for.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError as exc:
            got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
            assert _placeheld(got, **held) == (code, message), (
                f"expected {(code, message)!r}, got {got!r}"
            )
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def _refused(fn):
    """``(Error.Code, Error.Message)`` of the ClientError ``fn()`` raises; a success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _principals_of(iot, thing):
    """ListThingPrincipalsV2 of ``thing``, every page, as sorted (principal, type) pairs."""
    rows, kw = [], {"thingName": thing, "maxResults": 25}
    while True:
        page = iot.list_thing_principals_v2(**kw)
        rows += [(o["principal"], o.get("thingPrincipalType")) for o in page["thingPrincipalObjects"]]
        if not page.get("nextToken"):
            return sorted(rows)
        kw["nextToken"] = page["nextToken"]


def _things_of(iot, principal):
    """ListPrincipalThingsV2 of ``principal``, every page, as sorted (thing, type) pairs."""
    rows, kw = [], {"principal": principal, "maxResults": 25}
    while True:
        page = iot.list_principal_things_v2(**kw)
        rows += [(o["thingName"], o.get("thingPrincipalType"))
                 for o in page["principalThingObjects"]]
        if not page.get("nextToken"):
            return sorted(rows)
        kw["nextToken"] = page["nextToken"]


def _detach(iot, thing, principal):
    try:
        iot.detach_thing_principal(thingName=thing, principal=principal)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An EXCLUSIVE_THING attachment from a stack reads back with its type on both sides and keeps
    the certificate off a second thing; once an update drops it, that thing can take it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-iot-thingprincipalattachment.html
    """
    cf = ctx.client("cloudformation")
    iot = ctx.client("iot")
    stack = ctx.unique_name("sim2real-tpa-excl-")
    owner = ctx.unique_name("sim2real-tpa-owner-")
    spare = ctx.unique_name("sim2real-tpa-spare-")
    csr = _signing_request(ctx.unique_name("sim2real-tpa-dev-"))

    stack_id = create_stack(ctx, cf, stack, _doc(owner, spare, csr, True))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    cred = out["CredArn"]
    assert out["BondRef"] == f"{owner}|{cred}", (
        f"attachment Ref {out['BondRef']!r} is not '<thing name>|<certificate arn>'"
    )
    on_owner = until(lambda: _principals_of(iot, owner), bool)
    assert on_owner == [(cred, "EXCLUSIVE_THING")], f"ListThingPrincipalsV2(owner) {on_owner!r}"
    holders = until(lambda: _things_of(iot, cred), bool)
    assert holders == [(owner, "EXCLUSIVE_THING")], f"ListPrincipalThingsV2(cert) {holders!r}"

    # The use: an exclusively held certificate cannot be attached to another thing.
    ctx.on_cleanup(lambda: _detach(iot, spare, cred))
    got = _refused(lambda: iot.attach_thing_principal(thingName=spare, principal=cred))
    assert _placeheld(got, certificate_arn=cred, thing=owner) == (
        "InvalidRequestException",
        "Principal already has an exclusive Thing attached to it. Principal: <certificate_arn> "
        "Attached Exclusive Thing Name: <thing>"), (
        f"AttachThingPrincipal of the exclusive certificate to a second thing: {got!r}"
    )
    assert _principals_of(iot, spare) == [], "the refused attach left a principal on the thing"

    cf.update_stack(StackName=stack_id, TemplateBody=_doc(owner, spare, csr, False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"attachment-dropping update ended {status!r}"
    left = until(lambda: _things_of(iot, cred), lambda r: r == [])
    assert left == [], f"certificate still attached to {left!r}"
    still = iot.describe_thing(thingName=owner)
    assert still["thingName"] == owner, f"owner thing reads {still['thingName']!r} after the detach"

    # Released: the spare thing now accepts the certificate, non-exclusively by default.
    iot.attach_thing_principal(thingName=spare, principal=cred)
    moved = until(lambda: _things_of(iot, cred), bool)
    assert moved == [(spare, "NON_EXCLUSIVE_THING")], f"after release the cert is on {moved!r}"
    iot.detach_thing_principal(thingName=spare, principal=cred)
    detached = until(lambda: _things_of(iot, cred), lambda r: r == [])
    assert detached == [], f"in-band detach left {detached!r}"

    delete_stack(cf, stack_id)
    _expect_gone(lambda: iot.describe_thing(thingName=owner), "ResourceNotFoundException",
                 "Thing <account>:<thing> not found.", {"account": ctx.account, "thing": owner})
    cred_id = cred.rsplit("/", 1)[1]
    got = _refused(lambda: iot.describe_certificate(certificateId=cred_id))
    assert _placeheld(got, certificate_id=cred_id) == (
        "ResourceNotFoundException", "CertificateId <certificate_id> does not exist"), (
        f"DescribeCertificate after the stack delete: {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

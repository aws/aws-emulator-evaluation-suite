"""deploy-cloudformation-smsvoice-registration-attachment-read-back-retag-and-use."""
from __future__ import annotations

import base64
import json
import re
import struct
import time
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cloudformation-smsvoice-registration-attachment-read-back-retag-and-use"
GROUP = "deploy"
SERVICES = ["cloudformation", "pinpoint-sms-voice-v2"]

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


def expect_error(fn, code, message, undo=None, mask=None):
    """Assert ``fn()`` raises exactly ``(code, message)``, with ``mask`` read as ``<id>``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message")
        if mask is not None and text is not None:
            text = text.replace(mask, "<id>")
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

# An optional attachment field: a required one refuses DeleteRegistrationFieldValue.
_DOC_FIELD = "companyInfo.businessRegistrationDoc"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _opt_in_png() -> bytes:
    """A 3x2 grayscale PNG built from its chunks, so the attachment is a real image file."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))

    rows = b"".join(b"\x00" + bytes([0x20, 0x90, 0xF0]) for _ in range(2))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 3, 2, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def _attachment_template(label: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "OptInShot": {
                "Type": "AWS::SMSVOICE::RegistrationAttachment",
                "Properties": {
                    "AttachmentBody": base64.b64encode(_opt_in_png()).decode("ascii"),
                    "Tags": [{"Key": "sim2real-optin-label", "Value": label}],
                },
            },
        },
        "Outputs": {
            "ShotRef": {"Value": {"Ref": "OptInShot"}},
            "ShotId": {"Value": {"Fn::GetAtt": ["OptInShot", "RegistrationAttachmentId"]}},
            "ShotStatus": {"Value": {"Fn::GetAtt": ["OptInShot", "AttachmentStatus"]}},
        },
    })


def _user_tags(sms, arn):
    rows = sms.list_tags_for_resource(ResourceArn=arn)["Tags"]
    return {t["Key"]: t["Value"] for t in rows if not t["Key"].startswith("aws:")}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's registration attachment is the one SMS Voice lists and reads by id, retags in
    place on update, fills a toll-free registration's business document field, and once the stack is
    deleted is gone from SMS Voice and refused as a field value.
    """
    cfn = ctx.client("cloudformation")
    sms = ctx.client("pinpoint-sms-voice-v2")
    stack_name = ctx.unique_name("sim2real-smsattach-")

    stack_id = create_stack(ctx, cfn, stack_name, _attachment_template("first"))
    status = wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    out = stack_outputs(cfn, stack_id)
    partition = stack_id.split(":")[1]
    shot_id = out["ShotId"]
    assert re.fullmatch(r"attachment-[0-9a-f]{32}", shot_id), f"ShotId {shot_id!r}"
    want_arn = (f"arn:{partition}:sms-voice:{ctx.region}:{ctx.account}"
                f":registration-attachment/{shot_id}")
    assert out["ShotRef"] == want_arn, f"Ref {out['ShotRef']!r}, expected {want_arn!r}"

    # Ref against the full paged listing, never only a read keyed by the Ref.
    listed = until(
        lambda: [r for r in paginate(sms, "describe_registration_attachments",
                                     "RegistrationAttachments")
                 if r["RegistrationAttachmentArn"] == out["ShotRef"]],
        bool,
    )
    assert [r["RegistrationAttachmentId"] for r in listed] == [shot_id], (
        f"listing rows for the Ref: {listed!r}"
    )

    # The type's read handler: DescribeRegistrationAttachments by id.
    by_id = sms.describe_registration_attachments(
        RegistrationAttachmentIds=[shot_id])["RegistrationAttachments"]
    assert len(by_id) == 1, f"read by id returned {len(by_id)} rows: {by_id!r}"
    row = by_id[0]
    got = (row["RegistrationAttachmentArn"], row["AttachmentStatus"])
    assert got == (want_arn, "UPLOAD_COMPLETE"), f"read by id {got!r}"
    assert out["ShotStatus"] == row["AttachmentStatus"], (
        f"GetAtt AttachmentStatus {out['ShotStatus']!r}, service {row['AttachmentStatus']!r}"
    )
    first_tags = until(lambda: _user_tags(sms, want_arn),
                       lambda t: t.get("sim2real-optin-label") == "first")
    assert first_tags == {"sim2real": stack_name, "sim2real-optin-label": "first"}, (
        f"tags after create {first_tags!r}"
    )

    # Tags update with no interruption: the same attachment, created once, carries the new value.
    cfn.update_stack(StackName=stack_id, TemplateBody=_attachment_template("second"))
    status = wait_stack(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"retag update ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    assert stack_outputs(cfn, stack_id)["ShotId"] == shot_id, "retag replaced the attachment"
    second_tags = until(lambda: _user_tags(sms, want_arn),
                        lambda t: t.get("sim2real-optin-label") == "second")
    assert second_tags == {"sim2real": stack_name, "sim2real-optin-label": "second"}, (
        f"tags after update {second_tags!r}"
    )
    again = sms.describe_registration_attachments(
        RegistrationAttachmentIds=[shot_id])["RegistrationAttachments"]
    assert [r["CreatedTimestamp"] for r in again] == [row["CreatedTimestamp"]], (
        f"attachment after retag {again!r}, before {row!r}"
    )

    # Use: the attachment fills a draft toll-free registration's business document field.
    reg = sms.create_registration(
        RegistrationType="US_TOLL_FREE_REGISTRATION",
        Tags=[{"Key": "sim2real", "Value": stack_name}],
    )
    reg_id = reg["RegistrationId"]
    ctx.on_cleanup(_teardown(lambda: sms.delete_registration(RegistrationId=reg_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"registration-[0-9a-f]{32}", reg_id), f"RegistrationId {reg_id!r}"
    put = sms.put_registration_field_value(
        RegistrationId=reg_id, FieldPath=_DOC_FIELD, RegistrationAttachmentId=shot_id)
    assert (put["FieldPath"], put.get("RegistrationAttachmentId")) == (_DOC_FIELD, shot_id), (
        f"put field value answered {put!r}"
    )
    values = sms.describe_registration_field_values(
        RegistrationId=reg_id, FieldPaths=[_DOC_FIELD])["RegistrationFieldValues"]
    got_values = [(v["FieldPath"], v.get("RegistrationAttachmentId")) for v in values]
    assert got_values == [(_DOC_FIELD, shot_id)], f"field values {values!r}"
    sms.delete_registration_field_value(RegistrationId=reg_id, FieldPath=_DOC_FIELD)

    delete_stack(cfn, stack_id)
    gone = ("ResourceNotFoundException",
            'Resource Not Found - ResourceType="registration-attachment" ResourceId="<id>"')
    until_raises(lambda: sms.describe_registration_attachments(
        RegistrationAttachmentIds=[shot_id]))
    expect_error(lambda: sms.describe_registration_attachments(
        RegistrationAttachmentIds=[shot_id]), *gone, mask=shot_id)
    expect_error(lambda: sms.put_registration_field_value(
        RegistrationId=reg_id, FieldPath=_DOC_FIELD, RegistrationAttachmentId=shot_id), *gone, mask=shot_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""deploy-connect-prompt-from-missing-s3-object-rejected-beside-a-working-twin."""
from __future__ import annotations

import json
import re
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-connect-prompt-from-missing-s3-object-rejected-beside-a-working-twin"
GROUP = "deploy"
SERVICES = ["cloudformation", "connect"]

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





# ---- Check-specific: the template, then run(). ----

# The handler's refusal of an S3Uri naming no object, masked.
_REJECTED = (
    "The specified key does not exist. "
    "(Service: Connect, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _silence_wav() -> bytes:
    """Half a second of 8 kHz mono mu-law silence in a RIFF/WAVE container."""
    samples = bytes([0xFF]) * 4000
    fmt = struct.pack("<HHIIHHH", 7, 1, 8000, 8000, 1, 8, 0)
    chunks = [(b"fmt ", fmt), (b"fact", struct.pack("<I", len(samples))), (b"data", samples)]
    body = b"WAVE" + b"".join(tag + struct.pack("<I", len(raw)) + raw for tag, raw in chunks)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def _instance_template(alias):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Center": {"Type": "AWS::Connect::Instance", "Properties": {
            "InstanceAlias": alias,
            "IdentityManagementType": "CONNECT_MANAGED",
            "Attributes": {"InboundCalls": False, "OutboundCalls": False},
        }}},
        "Outputs": {"CenterArn": {"Value": {"Fn::GetAtt": ["Center", "Arn"]}}},
    })


def _prompt_template(instance_arn, name, s3_uri):
    """One AWS::Connect::Prompt; the twin stacks differ only in the object S3Uri names."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Announcement": {"Type": "AWS::Connect::Prompt", "Properties": {
            "InstanceArn": instance_arn, "Name": name, "S3Uri": s3_uri,
        }}},
        "Outputs": {"PromptArn": {"Value": {"Fn::GetAtt": ["Announcement", "PromptArn"]}}},
    })


def _prompts_named(connect, instance_id, *names):
    return sorted((p["Name"], p["Arn"]) for p in paginate(
        connect, "list_prompts", "PromptSummaryList", InstanceId=instance_id)
        if p.get("Name") in names)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack Prompt whose S3Uri names a missing object fails in the handler and rolls back.

    Its twin, the same template naming an object that exists, deploys a prompt on the same instance.
    """
    cfn = ctx.client("cloudformation")
    connect = ctx.client("connect")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cfncx-audio-")
    good_name = ctx.unique_name("welcome-")
    bad_name = ctx.unique_name("welcome-missing-")

    where = ({} if ctx.region == "us-east-1"
             else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}})
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="welcome.wav", Body=_silence_wav(),
                  ContentType="audio/wav")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="welcome.wav"),
                             "NoSuchBucket"))

    base_id = create_stack(ctx, cfn, ctx.unique_name("sim2real-cfncx-center-"),
                           _instance_template(ctx.unique_name("sim2real-cfncx-")))
    status = wait_stack(cfn, base_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"instance stack ended {status!r}: {decisive_rows(stack_events(cfn, base_id))!r}"
    )
    instance_arn = stack_outputs(cfn, base_id)["CenterArn"]
    uuid = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    arn_shape = rf"arn:aws[a-z-]*:connect:{re.escape(ctx.region)}:{ctx.account}:instance/{uuid}"
    assert re.fullmatch(arn_shape, instance_arn), (
        f"GetAtt Center.Arn {instance_arn!r} is not a Connect instance ARN ({arn_shape!r})"
    )
    instance_id = instance_arn.rsplit("/", 1)[1]

    # Positive control: the object exists, so the prompt deploys and Connect lists it.
    good_id = create_stack(ctx, cfn, ctx.unique_name("sim2real-cfncx-goodprompt-"),
                           _prompt_template(instance_arn, good_name,
                                            f"s3://{bucket}/welcome.wav"))
    status = wait_stack(cfn, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cfn, good_id))!r}"
    )
    good_arn = stack_outputs(cfn, good_id)["PromptArn"]
    prompt_shape = rf"{re.escape(instance_arn)}/prompt/{uuid}"
    assert re.fullmatch(prompt_shape, good_arn), (
        f"GetAtt Announcement.PromptArn {good_arn!r} is not a prompt of the instance "
        f"({prompt_shape!r})"
    )
    listed = until(lambda: _prompts_named(connect, instance_id, good_name), bool)
    assert listed == [(good_name, good_arn)], f"ListPrompts {listed!r}, GetAtt {good_arn!r}"

    # The one break: the same template, S3Uri naming a key the bucket never held.
    bad_id = create_stack(ctx, cfn, ctx.unique_name("sim2real-cfncx-badprompt-"),
                          _prompt_template(instance_arn, bad_name,
                                           f"s3://{bucket}/never-uploaded.wav"))
    status = wait_stack(cfn, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"rejected stack ended {status!r}"
    rows = validation_rows(cfn, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cfn, bad_id), "Announcement")
    got = handler_reason(reason, ctx.account, bucket, bad_name, instance_id)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # The handler refused the create, so Connect holds no prompt by that name; the twin stays.
    listed = _prompts_named(connect, instance_id, good_name, bad_name)
    assert listed == [(good_name, good_arn)], f"ListPrompts after the rollback {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

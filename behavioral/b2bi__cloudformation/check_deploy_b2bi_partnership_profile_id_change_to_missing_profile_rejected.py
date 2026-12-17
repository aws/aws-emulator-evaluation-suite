"""deploy-b2bi-partnership-profile-id-change-to-missing-profile-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-b2bi-partnership-profile-id-change-to-missing-profile-rejected"
GROUP = "deploy"
SERVICES = ["b2bi", "cloudformation"]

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

_X12 = {"TransactionSet": "X12_940", "Version": "VERSION_4010"}
_PHONE = "+12065550142"


def _template(names, email, owner):
    """One profile, one capability and a partnership whose ProfileId is ``owner``."""
    bucket_arn = {"Fn::GetAtt": ["Store", "Arn"]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Store": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": names["bucket"],
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True, "BlockPublicPolicy": True,
                    "IgnorePublicAcls": True, "RestrictPublicBuckets": True,
                },
            }},
            "StoreAccess": {"Type": "AWS::S3::BucketPolicy", "Properties": {
                "Bucket": {"Ref": "Store"},
                "PolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Sid": "B2biReadWrite",
                    "Effect": "Allow",
                    "Principal": {"Service": "b2bi.amazonaws.com"},
                    "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
                    "Resource": [bucket_arn, {"Fn::Join": ["", [bucket_arn, "/*"]]}],
                    "Condition": {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}},
                }]},
            }},
            "Converter": {"Type": "AWS::B2BI::Transformer", "Properties": {
                "Name": names["transformer"],
                "Status": "active",
                "InputConversion": {"FromFormat": "X12", "FormatOptions": {"X12": _X12}},
                "Mapping": {"TemplateLanguage": "JSONATA", "Template": "$.transactionSets"},
            }},
            "Inbound": {"Type": "AWS::B2BI::Capability", "DependsOn": "StoreAccess", "Properties": {
                "Name": names["capability"],
                "Type": "edi",
                "Configuration": {"Edi": {
                    "CapabilityDirection": "INBOUND",
                    "Type": {"X12Details": _X12},
                    "TransformerId": {"Ref": "Converter"},
                    "InputLocation": {"BucketName": {"Ref": "Store"}, "Key": "inbound"},
                    "OutputLocation": {"BucketName": {"Ref": "Store"}, "Key": "converted"},
                }},
            }},
            "First": {"Type": "AWS::B2BI::Profile", "Properties": {
                "Name": names["first"], "BusinessName": "AnyCompany",
                "Phone": _PHONE, "Logging": "DISABLED",
            }},
            "Trading": {"Type": "AWS::B2BI::Partnership", "Properties": {
                "Name": names["partnership"],
                "Email": email,
                "ProfileId": owner,
                "Capabilities": [{"Ref": "Inbound"}],
                "Tags": [{"Key": "sim2real-partnership", "Value": names["partnership"]}],
            }},
        },
        "Outputs": {
            "FirstId": {"Value": {"Ref": "First"}},
            "CapabilityId": {"Value": {"Ref": "Inbound"}},
            "PartnershipId": {"Value": {"Ref": "Trading"}},
        },
    })


def _clear_bucket(s3, bucket):
    """Remove what was written into the stack's bucket so the stack can delete it."""
    try:
        objects = paginate(s3, "list_objects_v2", "Contents", Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for obj in objects:
        s3.delete_object(Bucket=bucket, Key=obj["Key"])


def _owned(b2bi, profile_id, name):
    """Ids of the partnerships named ``name`` that ListPartnerships returns for ``profile_id``."""
    return [p["partnershipId"]
            for p in paginate(b2bi, "list_partnerships", "partnerships", profileId=profile_id)
            if p["name"] == name]


_MISSING_PROFILE = "p-0123456789abcdef0"
_REJECTED = (
    f"Profile with profileId {_MISSING_PROFILE} not found. "
    "(Service: B2Bi, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "NotFound",
)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Moving an AWS::B2BI::Partnership to a ProfileId that does not exist is refused by b2bi.

    The stack rolls back and the original partnership keeps its id, profile and listing.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-b2bi-partnership.html
    """
    cf = ctx.client("cloudformation")
    b2bi = ctx.client("b2bi")
    s3 = ctx.client("s3")
    names = {part: ctx.unique_name(f"sim2real-xsvc-b2bi-ptmp-{part}-")
             for part in ("transformer", "capability", "first", "partnership")}
    names["bucket"] = ctx.unique_name("sim2real-xsvc-b2bi-ptmp-").lower()
    email = f"{ctx.unique_name('sim2real-ptmp-')}@example.com"

    # Positive control: the same partnership under a profile the stack owns deploys.
    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-cfn-b2bi-ptmp-"),
                            _template(names, email, {"Ref": "First"}))
    ctx.on_cleanup(lambda: _clear_bucket(s3, names["bucket"]))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    before = stack_outputs(cf, stack_id)
    partnership_id, first = before["PartnershipId"], before["FirstId"]
    assert re.fullmatch(r"ps-[0-9a-f]{17}", partnership_id), (
        f"Ref {partnership_id!r} is not a partnership id")
    # The missing profile id used below has this same shape.
    assert re.fullmatch(r"p-[0-9a-f]{17}", first), f"Ref {first!r} is not a profile id"
    original = b2bi.get_partnership(partnershipId=partnership_id)
    assert original["profileId"] == first, f"partnership profileId {original['profileId']!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(names, email, _MISSING_PROFILE))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"update to a missing profile ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    events = stack_events(cf, stack_id)
    reason = failed_reason(events, "Trading", "UPDATE_FAILED")
    got = handler_reason(reason, ctx.account, *names.values())
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # The refused replacement left the original partnership exactly where it was.
    after = stack_outputs(cf, stack_id)
    assert after["PartnershipId"] == partnership_id, f"Ref moved to {after['PartnershipId']!r}"
    kept = b2bi.get_partnership(partnershipId=partnership_id)
    seen = (kept["profileId"], kept["name"], kept["email"], kept["createdAt"])
    want = (first, names["partnership"], email, original["createdAt"])
    assert seen == want, f"after the rollback the partnership reads {seen!r}, expected {want!r}"
    listed = _owned(b2bi, first, names["partnership"])
    assert listed == [partnership_id], f"ListPartnerships for the profile found {listed!r}"

    _clear_bucket(s3, names["bucket"])
    delete_stack(cf, stack_id)
    until_raises(lambda: b2bi.get_partnership(partnershipId=partnership_id))
    expect_error(lambda: b2bi.get_partnership(partnershipId=partnership_id),
                 "ResourceNotFoundException", f"Partnership with partnershipId {partnership_id} not found.")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

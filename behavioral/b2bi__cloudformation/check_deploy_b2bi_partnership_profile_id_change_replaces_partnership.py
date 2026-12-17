"""deploy-b2bi-partnership-profile-id-change-replaces-partnership."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-b2bi-partnership-profile-id-change-replaces-partnership"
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












def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")




# ---- Check-specific: the template, then run(). ----

_X12 = {"TransactionSet": "X12_856", "Version": "VERSION_4010"}
_PHONE = "+12065550142"


def _partnership_template(names, email, owner):
    """Two profiles, one capability and a partnership owned by the profile named ``owner``."""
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
            "Second": {"Type": "AWS::B2BI::Profile", "Properties": {
                "Name": names["second"], "BusinessName": "Example Corp",
                "Phone": _PHONE, "Logging": "DISABLED",
            }},
            "Trading": {"Type": "AWS::B2BI::Partnership", "Properties": {
                "Name": names["partnership"],
                "Email": email,
                "ProfileId": {"Ref": owner},
                "Capabilities": [{"Ref": "Inbound"}],
                "Tags": [{"Key": "sim2real-partnership", "Value": names["partnership"]}],
            }},
        },
        "Outputs": {
            "FirstId": {"Value": {"Ref": "First"}},
            "SecondId": {"Value": {"Ref": "Second"}},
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


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing ProfileId on an AWS::B2BI::Partnership replaces it: a new partnership under the new
    profile, the old one gone from b2bi, both profiles and the capability kept.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-b2bi-partnership.html
    """
    cf = ctx.client("cloudformation")
    b2bi = ctx.client("b2bi")
    s3 = ctx.client("s3")
    names = {part: ctx.unique_name(f"sim2real-xsvc-b2bi-ptrp-{part}-")
             for part in ("transformer", "capability", "first", "second", "partnership")}
    names["bucket"] = ctx.unique_name("sim2real-xsvc-b2bi-ptrp-").lower()
    email = f"{ctx.unique_name('sim2real-ptrp-')}@example.com"

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-cfn-b2bi-ptrp-"),
                            _partnership_template(names, email, "First"))
    ctx.on_cleanup(lambda: _clear_bucket(s3, names["bucket"]))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    before = stack_outputs(cf, stack_id)
    old_id, first, second = before["PartnershipId"], before["FirstId"], before["SecondId"]
    shapes = (re.fullmatch(r"ps-[0-9a-f]{17}", old_id),
              re.fullmatch(r"p-[0-9a-f]{17}", first), re.fullmatch(r"p-[0-9a-f]{17}", second))
    assert all(shapes), f"stack outputs are not partnership and profile ids: {before!r}"
    assert _owned(b2bi, first, names["partnership"]) == [old_id], "first profile lacks the partnership"
    old = b2bi.get_partnership(partnershipId=old_id)
    assert old["profileId"] == first, f"partnership profileId {old['profileId']!r}, expected {first!r}"
    profiles_before = {p: b2bi.get_profile(profileId=p)["createdAt"] for p in (first, second)}

    cf.update_stack(StackName=stack_id,
                    TemplateBody=_partnership_template(names, email, "Second"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"ProfileId update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after = stack_outputs(cf, stack_id)
    new_id = after["PartnershipId"]
    assert re.fullmatch(r"ps-[0-9a-f]{17}", new_id), f"Ref {new_id!r} is not a partnership id"
    assert new_id != old_id, f"the partnership kept its id {old_id!r} across a ProfileId change"
    assert (after["FirstId"], after["SecondId"], after["CapabilityId"]) == (
        first, second, before["CapabilityId"]), f"a sibling was replaced: {after!r}"

    new = b2bi.get_partnership(partnershipId=new_id)
    seen = (new["profileId"], new["name"], new["email"], new["capabilities"])
    want = (second, names["partnership"], email, [before["CapabilityId"]])
    assert seen == want, f"replacement partnership reads {seen!r}, expected {want!r}"
    assert new["createdAt"] > old["createdAt"], (
        f"replacement createdAt {new['createdAt']!r} is not after {old['createdAt']!r}"
    )
    until_raises(lambda: b2bi.get_partnership(partnershipId=old_id))
    refused = _refusal(lambda: b2bi.get_partnership(partnershipId=old_id))
    want = ("ResourceNotFoundException", f"Partnership with partnershipId {old_id} not found.")
    assert refused == want, f"expected {want!r}, got {refused!r}"
    assert _owned(b2bi, first, names["partnership"]) == [], "the old profile still lists it"
    assert _owned(b2bi, second, names["partnership"]) == [new_id], "the new profile lacks it"
    profiles_after = {p: b2bi.get_profile(profileId=p)["createdAt"] for p in (first, second)}
    assert profiles_after == profiles_before, (
        f"profiles changed across the update: {profiles_before!r} -> {profiles_after!r}"
    )

    _clear_bucket(s3, names["bucket"])
    delete_stack(cf, stack_id)
    until_raises(lambda: b2bi.get_partnership(partnershipId=new_id))
    refused = _refusal(lambda: b2bi.get_partnership(partnershipId=new_id))
    want = ("ResourceNotFoundException", f"Partnership with partnershipId {new_id} not found.")
    assert refused == want, f"expected {want!r}, got {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

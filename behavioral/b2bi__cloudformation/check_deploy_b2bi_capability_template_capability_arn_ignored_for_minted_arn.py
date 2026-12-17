"""deploy-b2bi-capability-template-capability-arn-ignored-for-minted-arn."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-b2bi-capability-template-capability-arn-ignored-for-minted-arn"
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

_X12 = {"TransactionSet": "X12_810", "Version": "VERSION_4010"}
_UNMINTED = "ca-0123456789abcdef0"


def _capability_template(bucket, transformer, capability):
    """A bucket b2bi may use, an inbound X12 810 transformer and a capability naming a CapabilityArn."""
    bucket_arn = {"Fn::GetAtt": ["Store", "Arn"]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Store": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": bucket,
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
                "Name": transformer,
                "Status": "active",
                "InputConversion": {"FromFormat": "X12", "FormatOptions": {"X12": _X12}},
                "Mapping": {"TemplateLanguage": "JSONATA", "Template": "$.transactionSets"},
            }},
            "Inbound": {"Type": "AWS::B2BI::Capability", "DependsOn": "StoreAccess", "Properties": {
                "Name": capability,
                "Type": "edi",
                "CapabilityArn": {"Fn::Sub": "arn:${AWS::Partition}:b2bi:${AWS::Region}:"
                                             "${AWS::AccountId}:capability/" + _UNMINTED},
                "Configuration": {"Edi": {
                    "CapabilityDirection": "INBOUND",
                    "Type": {"X12Details": _X12},
                    "TransformerId": {"Ref": "Converter"},
                    "InputLocation": {"BucketName": {"Ref": "Store"}, "Key": "inbound"},
                    "OutputLocation": {"BucketName": {"Ref": "Store"}, "Key": "converted"},
                }},
                "Tags": [{"Key": "sim2real-capability", "Value": capability}],
            }},
        },
        "Outputs": {
            "CapabilityId": {"Value": {"Ref": "Inbound"}},
            "CapabilityArn": {"Value": {"Fn::GetAtt": ["Inbound", "CapabilityArn"]}},
            "TransformerId": {"Value": {"Ref": "Converter"}},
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


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CapabilityArn written into an AWS::B2BI::Capability template is ignored: b2bi mints it.

    GetAtt CapabilityArn equals GetCapability's ARN for the Ref'd id, never the template's value.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-b2bi-capability.html
    """
    cf = ctx.client("cloudformation")
    b2bi = ctx.client("b2bi")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-b2bi-capro-").lower()
    transformer = ctx.unique_name("sim2real-xsvc-b2bi-capro-tr-")
    capability = ctx.unique_name("sim2real-xsvc-b2bi-capro-ca-")

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-cfn-b2bi-capro-"),
                            _capability_template(bucket, transformer, capability))
    ctx.on_cleanup(lambda: _clear_bucket(s3, bucket))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    capability_id = out["CapabilityId"]
    assert re.fullmatch(r"ca-[0-9a-f]{17}", capability_id), (
        f"Ref {capability_id!r} is not a capability id")
    partition = stack_id.split(":")[1]
    supplied = (f"arn:{partition}:b2bi:{ctx.region}:{ctx.account}"
                f":capability/{_UNMINTED}")
    minted = f"arn:{partition}:b2bi:{ctx.region}:{ctx.account}:capability/{capability_id}"
    assert capability_id != _UNMINTED, f"Ref took the template's id {capability_id!r}"

    listed = [c["capabilityId"]
              for c in paginate(b2bi, "list_capabilities", "capabilities") if c["name"] == capability]
    assert listed == [capability_id], f"ListCapabilities by name found {listed!r}"
    got = b2bi.get_capability(capabilityId=capability_id)
    assert (out["CapabilityArn"], got["capabilityArn"]) == (minted, minted), (
        f"GetAtt CapabilityArn {out['CapabilityArn']!r}, GetCapability {got['capabilityArn']!r}, "
        f"expected {minted!r}"
    )
    assert out["CapabilityArn"] != supplied, f"GetAtt echoes the template's {supplied!r}"
    edi = got["configuration"]["edi"]
    seen = (got["name"], got["type"], edi["transformerId"], edi["capabilityDirection"],
            edi["inputLocation"], edi["outputLocation"])
    want = (capability, "edi", out["TransformerId"], "INBOUND",
            {"bucketName": bucket, "key": "inbound"}, {"bucketName": bucket, "key": "converted"})
    assert seen == want, f"GetCapability reads {seen!r}, expected {want!r}"
    # The ARN the template named never existed as a capability.
    refused = _refusal(lambda: b2bi.get_capability(capabilityId=_UNMINTED))
    want = ("ResourceNotFoundException", f"Capability ID {_UNMINTED} not found.")
    assert refused == want, f"expected {want!r}, got {refused!r}"

    _clear_bucket(s3, bucket)
    delete_stack(cf, stack_id)
    until_raises(lambda: b2bi.get_capability(capabilityId=capability_id))
    refused = _refusal(lambda: b2bi.get_capability(capabilityId=capability_id))
    want = ("ResourceNotFoundException", f"Capability ID {capability_id} not found.")
    assert refused == want, f"expected {want!r}, got {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""deploy-cfn-kinesis-channel-name-change-plans-replacement-tag-change-in-place."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-kinesis-channel-name-change-plans-replacement-tag-change-in-place"
GROUP = "deploy"
SERVICES = ["cloudformation", "kinesis"]

_STACK_BUDGET_S = 900.0


def _settle(cfn, stack_id, budget_s=_STACK_BUDGET_S):
    """Poll DescribeStacks until the status leaves every *_IN_PROGRESS state; return it."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _tear_down_stack(cfn, stack_id):
    """Delete the stack once it is settled; raise unless it reaches DELETE_COMPLETE."""
    if _settle(cfn, stack_id) == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _empty(s3, bucket):
    """Remove whatever objects the bucket holds so the stack can delete it; a gone bucket is done."""
    try:
        pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        keys = [o["Key"] for page in pages for o in page.get("Contents", [])]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for key in keys:
        s3.delete_object(Bucket=bucket, Key=key)


def _change_set_ready(cfn, stack_id, change_set, budget_s=180.0):
    """Poll DescribeChangeSet until CREATE_COMPLETE; return its Changes, raise on any other end."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_change_set(StackName=stack_id, ChangeSetName=change_set)
        if desc["Status"] == "CREATE_COMPLETE":
            return desc["Changes"]
        if desc["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            raise AssertionError(f"change set ended {desc['Status']!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {desc['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _template(stream, bucket, channel, label):
    """An on-demand stream delivering through a channel named ``channel`` (tagged ``label``)."""
    bucket_arn = {"Fn::GetAtt": ["Sink", "Arn"]}
    role = {
        "Type": "AWS::IAM::Role",
        "Properties": {
            "AssumeRolePolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"Service": "kinesis.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}},
                }],
            },
            "Policies": [{
                "PolicyName": "deliver-to-sink",
                "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
                         "Resource": bucket_arn},
                        {"Effect": "Allow",
                         "Action": ["s3:PutObject", "s3:AbortMultipartUpload",
                                    "s3:ListMultipartUploadParts"],
                         "Resource": {"Fn::Sub": "${Sink.Arn}/*"}},
                    ],
                },
            }],
        },
    }
    resources = {
        "Sink": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": bucket}},
        "Deliverer": role,
        "Source": {"Type": "AWS::Kinesis::Stream",
                   "Properties": {"Name": stream,
                                  "StreamModeDetails": {"StreamMode": "ON_DEMAND"}}},
        "Pipe": {
            "Type": "AWS::Kinesis::Channel",
            "Properties": {
                "ChannelName": channel,
                "Tags": [{"Key": "label", "Value": label}],
                "ServiceExecutionRoleARN": {"Fn::GetAtt": ["Deliverer", "Arn"]},
                "StreamConfigurationList": [{
                    "StreamARN": {"Fn::GetAtt": ["Source", "Arn"]},
                    "RecordConfiguration": {"RecordFormatType": "JSON"},
                }],
                "S3DestinationConfiguration": {"StorageConfiguration": {
                    "BucketARN": bucket_arn,
                    "ExpectedBucketOwner": {"Ref": "AWS::AccountId"},
                    "CompressionType": "GZIP",
                }},
            },
        },
    }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": {"ChannelRef": {"Value": {"Ref": "Pipe"}}}})


def _ref(cfn, stack_id):
    outputs = cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])
    return {o["OutputKey"]: o["OutputValue"] for o in outputs}["ChannelRef"]


def _plan(cfn, ctx, stack_id, template):
    """``(change set name, [(logical id, action, replacement, [(property, recreation)])])``."""
    name = ctx.unique_name("sim2real-chr-plan-")
    cfn.create_change_set(StackName=stack_id, ChangeSetName=name, TemplateBody=template,
                          Capabilities=["CAPABILITY_IAM"], ChangeSetType="UPDATE")
    rows = []
    for change in _change_set_ready(cfn, stack_id, name):
        rc = change["ResourceChange"]
        props = sorted((d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                       for d in rc.get("Details", []) if d["Target"]["Attribute"] == "Properties")
        rows.append((rc["LogicalResourceId"], rc["Action"], rc.get("Replacement"), props))
    return name, rows


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Kinesis Channel's ChannelName is create-only: renaming it plans a replacement, while a tag
    change plans none and, applied, keeps the channel's ARN and id and shows the new tag.
    """
    cfn = ctx.client("cloudformation")
    kinesis = ctx.client("kinesis")
    s3 = ctx.client("s3")
    stream = ctx.unique_name("sim2real-chr-src-")
    bucket = ctx.unique_name("sim2real-chr-sink-")
    name = ctx.unique_name("sim2real-chr-one-")
    stack_name = ctx.unique_name("sim2real-chr-stack-")

    stack_id = cfn.create_stack(StackName=stack_name,
                                TemplateBody=_template(stream, bucket, name, "first"),
                                Capabilities=["CAPABILITY_IAM"],
                                Tags=[{"Key": "sim2real", "Value": stack_name}])["StackId"]
    ctx.on_cleanup(lambda: _tear_down_stack(cfn, stack_id))
    ctx.on_cleanup(lambda: _empty(s3, bucket))
    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    arn = _ref(cfn, stack_id)
    first = kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]
    assert (first["ChannelName"], first["ChannelStatus"]) == (name, "ACTIVE"), (
        f"channel after create: {(first['ChannelName'], first['ChannelStatus'])!r}")

    renamed = ctx.unique_name("sim2real-chr-two-")
    rename_set, rename_plan = _plan(cfn, ctx, stack_id, _template(stream, bucket, renamed, "first"))
    assert rename_plan == [("Pipe", "Modify", "True", [("ChannelName", "Always")])], (
        f"rename change set planned {rename_plan!r}")
    cfn.delete_change_set(StackName=stack_id, ChangeSetName=rename_set)

    # The legal neighbour: a mutable property on the same channel.
    tag_set, tag_plan = _plan(cfn, ctx, stack_id, _template(stream, bucket, name, "second"))
    assert tag_plan == [("Pipe", "Modify", "False", [("Tags", "Never")])], (
        f"tag change set planned {tag_plan!r}")
    cfn.execute_change_set(StackName=stack_id, ChangeSetName=tag_set)
    status = _settle(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"tag update ended {status!r}"

    assert _ref(cfn, stack_id) == arn, "the tag update changed the channel's Ref"
    after = kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]
    got = (after["ChannelName"], after["ChannelId"] == first["ChannelId"])
    assert got == (name, True), f"channel after the tag update (name, same id): {got!r}"
    tags_now = {t["Key"]: t["Value"]
                for t in kinesis.list_tags_for_resource(ResourceARN=arn)["Tags"]}
    assert tags_now.get("label") == "second", f"channel tags after the update: {tags_now!r}"
    listed = sorted(c["ChannelName"] for page in kinesis.get_paginator("list_channels").paginate()
                    for c in page["ChannelSummaries"] if c["ChannelName"] in (name, renamed))
    assert listed == [name], f"ListChannels shows {listed!r} of the original and planned names"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

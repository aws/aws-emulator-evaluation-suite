"""deploy-cfn-kinesis-channel-execution-role-change-requires-replacement."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-kinesis-channel-execution-role-change-requires-replacement"
GROUP = "deploy"
SERVICES = ["cloudformation", "kinesis"]

_DEPLOY_S = 900.0


def _delivery_role() -> dict:
    """A role the Kinesis service may assume from this account's channels, writing to the bucket."""
    return {
        "Type": "AWS::IAM::Role",
        "Properties": {
            "AssumeRolePolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                    "Principal": {"Service": "kinesis.amazonaws.com"},
                    "Condition": {
                        "StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}},
                        "ArnLike": {"aws:SourceArn": {"Fn::Sub":
                            "arn:${AWS::Partition}:kinesis:${AWS::Region}:${AWS::AccountId}:channel/*"}},
                    },
                }],
            },
            "Policies": [{
                "PolicyName": "deliver-to-bucket",
                "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {"Effect": "Allow",
                         "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads"],
                         "Resource": {"Fn::GetAtt": ["Sink", "Arn"]}},
                        {"Effect": "Allow",
                         "Action": ["s3:PutObject", "s3:CreateMultipartUpload", "s3:UploadPart",
                                    "s3:CompleteMultipartUpload", "s3:ListMultipartUploads",
                                    "s3:ListMultipartUploadParts"],
                         "Resource": {"Fn::Sub": "${Sink.Arn}/*"}},
                    ],
                },
            }],
        },
    }


def _template(names: dict, *, role: str, stage: str, channel: str = "channel",
              source: str = "Source") -> str:
    """The stack; a stream takes one S3-destination channel, so a replacement reads a new stream."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Sink": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": names["bucket"]}},
            "FirstRole": _delivery_role(),
            "SecondRole": _delivery_role(),
            "Source": {"Type": "AWS::Kinesis::Stream",
                       "Properties": {"Name": names["stream"],
                                      "StreamModeDetails": {"StreamMode": "ON_DEMAND"}}},
            "SpareSource": {"Type": "AWS::Kinesis::Stream",
                            "Properties": {"Name": names["spare"],
                                           "StreamModeDetails": {"StreamMode": "ON_DEMAND"}}},
            "Channel": {
                "Type": "AWS::Kinesis::Channel",
                "Properties": {
                    "ChannelName": names[channel],
                    "ServiceExecutionRoleARN": {"Fn::GetAtt": [role, "Arn"]},
                    "StreamConfigurationList": [{
                        "StreamARN": {"Fn::GetAtt": [source, "Arn"]},
                        "RecordConfiguration": {"RecordFormatType": "JSON"},
                    }],
                    "S3DestinationConfiguration": {"StorageConfiguration": {
                        "BucketARN": {"Fn::GetAtt": ["Sink", "Arn"]},
                        "ExpectedBucketOwner": {"Ref": "AWS::AccountId"},
                        "CompressionType": "NONE",
                    }},
                    "Tags": [{"Key": "stage", "Value": stage}],
                },
            },
        },
        "Outputs": {
            "ChannelArn": {"Value": {"Ref": "Channel"}},
            "FirstRoleArn": {"Value": {"Fn::GetAtt": ["FirstRole", "Arn"]}},
            "SecondRoleArn": {"Value": {"Fn::GetAtt": ["SecondRole", "Arn"]}},
        },
    })


def _settled(cfn, stack_id: str, budget_s: float = _DEPLOY_S) -> str:
    """The first stack status that is neither in progress nor awaiting review."""
    end = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; anything else raises."""
    status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status.endswith("_IN_PROGRESS"):
        _settled(cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    status = _settled(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _clear_bucket(s3, bucket: str) -> None:
    """Remove any object the channel delivered so the stack can delete its bucket."""
    try:
        pages = list(s3.get_paginator("list_objects_v2").paginate(Bucket=bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    keys = [{"Key": o["Key"]} for p in pages for o in p.get("Contents", [])]
    for i in range(0, len(keys), 1000):
        s3.delete_objects(Bucket=bucket, Delete={"Objects": keys[i:i + 1000]})


def _planned(cfn, ctx, stack_id: str, body: str):
    """Create an UPDATE change set; return (id, [(action, logical id, replacement, details)])."""
    cs_id = cfn.create_change_set(StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-chrole-"),
                                  ChangeSetType="UPDATE", TemplateBody=body,
                                  Capabilities=["CAPABILITY_IAM"])["Id"]
    end = time.monotonic() + 300
    while True:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > end:
            raise AssertionError(f"change set still {cs['Status']!r} after 300s")
        time.sleep(2)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    rows = []
    for c in cs["Changes"]:
        rc = c["ResourceChange"]
        details = sorted((d["Target"].get("Attribute"), d["Target"].get("Name"),
                          d["Target"].get("RequiresRecreation")) for d in rc.get("Details", []))
        rows.append((rc["Action"], rc["LogicalResourceId"], rc.get("Replacement"), details))
    return cs_id, rows


def _outputs(cfn, stack_id: str) -> dict:
    return {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}


def _arns_named(kin, name: str) -> list:
    return [c["ChannelARN"] for p in kin.get_paginator("list_channels").paginate()
            for c in p["ChannelSummaries"] if c["ChannelName"] == name]


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, never under half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _until_unresolved(kin, arn: str, budget_s: float, cap_s: float) -> None:
    """Poll DescribeChannel until it refuses the ARN; raise if it still resolves at the budget."""
    end = time.monotonic() + budget_s
    while True:
        try:
            status = kin.describe_channel(ChannelARN=arn)["ChannelDescription"]["ChannelStatus"]
        except ClientError:
            return
        if time.monotonic() > end:
            if budget_s < cap_s:
                raise TimeoutError(
                    f"the replaced channel still reads {status!r} after {budget_s:.0f}s"
                    ": the run budget ended first; not graded"
                )
            raise AssertionError(f"the replaced channel still reads {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _refusal(call) -> tuple:
    """The (code, message) a call is refused with; a call that succeeds fails the check."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded where a refusal was expected")


def _channel_view(kin, arn: str):
    desc = kin.describe_channel(ChannelARN=arn)["ChannelDescription"]
    labels = {t["Key"]: t["Value"] for t in kin.list_tags_for_resource(ResourceARN=arn)["Tags"]}
    return desc["ChannelStatus"], desc["ServiceExecutionRoleARN"], labels.get("stage")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Kinesis Channel's ServiceExecutionRoleARN is create-only: swapping it replaces the channel,
    so the stack ends on a new channel ARN holding the new role and the old ARN is not found, while
    a tag change applies in place to the same channel ARN."""
    cfn = ctx.client("cloudformation")
    kin = ctx.client("kinesis")
    s3 = ctx.client("s3")
    names = {"bucket": ctx.unique_name("sim2real-chrole-sink-"),
             "stream": ctx.unique_name("sim2real-chrole-src-"),
             "channel": ctx.unique_name("sim2real-chrole-ch-"),
             "renamed": ctx.unique_name("sim2real-chrole-ch2-"),
             "spare": ctx.unique_name("sim2real-chrole-src2-")}

    stack_id = cfn.create_stack(StackName=ctx.unique_name("sim2real-chrole-stack-"),
                                TemplateBody=_template(names, role="FirstRole", stage="one"),
                                Capabilities=["CAPABILITY_IAM"],
                                Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))
    ctx.on_cleanup(lambda: _clear_bucket(s3, names["bucket"]))
    status = _settled(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"the channel stack ended {status!r}"
    out = _outputs(cfn, stack_id)
    arn = out["ChannelArn"]
    before = _channel_view(kin, arn)
    assert before == ("ACTIVE", out["FirstRoleArn"], "one"), f"the new channel read {before!r}"

    # Legal neighbour: a tag change is planned in place and keeps the channel ARN.
    tag_cs, tag_rows = _planned(cfn, ctx, stack_id,
                                _template(names, role="FirstRole", stage="two"))
    assert [(a, lid, rep) for a, lid, rep, _ in tag_rows] == [("Modify", "Channel", "False")], (
        f"the tag change planned {tag_rows!r}")
    assert {d[2] for d in tag_rows[0][3]} == {"Never"}, (
        f"the tag change's details {tag_rows[0][3]!r} require recreation")
    cfn.execute_change_set(ChangeSetName=tag_cs)
    status = _settled(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"the tag update ended {status!r}"
    listed = _arns_named(kin, names["channel"])
    after = _channel_view(kin, arn)
    assert (listed, after) == ([arn], ("ACTIVE", out["FirstRoleArn"], "two")), (
        f"after the tag update ListChannels gave {len(listed)} ARN(s), same={listed == [arn]}, "
        f"and the channel read {after!r}")

    # The role swap alone is what forces recreation.
    role_cs, role_rows = _planned(cfn, ctx, stack_id,
                                  _template(names, role="SecondRole", stage="two"))
    want = [("Modify", "Channel", "True",
             [("Properties", "ServiceExecutionRoleARN", "Always")])]
    assert role_rows == want, f"the role swap planned {role_rows!r}, expected {want!r}"
    cfn.delete_change_set(ChangeSetName=role_cs)

    # Executed: a channel name and a stream's S3 channel are unique, so the replacement that takes
    # the new role also takes a new name and the spare stream.
    swap_cs, swap_rows = _planned(cfn, ctx, stack_id,
                                  _template(names, role="SecondRole", stage="two", channel="renamed",
                                            source="SpareSource"))
    want = [("Modify", "Channel", "True",
             [("Properties", "ChannelName", "Always"),
              ("Properties", "ServiceExecutionRoleARN", "Always"),
              ("Properties", "StreamConfigurationList", "Always")])]
    assert swap_rows == want, f"the executed swap planned {swap_rows!r}, expected {want!r}"
    cfn.execute_change_set(ChangeSetName=swap_cs)
    status = _settled(cfn, stack_id)
    failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
              for e in cfn.describe_stack_events(StackName=stack_id)["StackEvents"]
              if e["ResourceStatus"].endswith("_FAILED")]
    assert status == "UPDATE_COMPLETE", f"the role swap ended {status!r}: {failed!r}"

    new_out = _outputs(cfn, stack_id)
    new_arn = new_out["ChannelArn"]
    assert new_arn != arn, "the role swap kept the original channel ARN"
    replaced = (_arns_named(kin, names["renamed"]), _channel_view(kin, new_arn))
    assert replaced == ([new_arn], ("ACTIVE", new_out["SecondRoleArn"], "two")), (
        f"the replacement listed {len(replaced[0])} ARN(s), same={replaced[0] == [new_arn]}, "
        f"and read {replaced[1]!r}")

    gone = ("ResourceNotFoundException",
            f"Channel {arn.rsplit('/', 1)[1]} under account {ctx.account} not found.")
    _until_unresolved(kin, arn, _budget_s(ctx, 300.0, 120), 300.0)
    seen = _refusal(lambda: kin.describe_channel(ChannelARN=arn))
    assert seen == gone, f"DescribeChannel on the replaced ARN gave {seen!r}, expected {gone!r}"
    assert _arns_named(kin, names["channel"]) == [], "the original channel name is still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

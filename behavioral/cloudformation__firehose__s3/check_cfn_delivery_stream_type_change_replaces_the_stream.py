"""cfn-delivery-stream-type-change-replaces-the-stream."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-delivery-stream-type-change-replaces-the-stream"
GROUP = "deploy"
SERVICES = ['cloudformation', 'firehose', 's3']

_FIREHOSE_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "firehose.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

_S3_ACTIONS = [
    "s3:AbortMultipartUpload",
    "s3:GetBucketLocation",
    "s3:GetObject",
    "s3:ListBucket",
    "s3:ListBucketMultipartUploads",
    "s3:PutObject",
]

_KINESIS_ACTIONS = [
    "kinesis:DescribeStream",
    "kinesis:GetShardIterator",
    "kinesis:GetRecords",
    "kinesis:ListShards",
]

_TAGS = [{"Key": "sim2real", "Value": "true"}]


def _poll_until(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s; last result: {last!r}")


def _empty_and_delete_bucket(s3, name: str) -> None:
    """Delete every object version, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            targets = [
                {"Key": o["Key"], "VersionId": o["VersionId"]}
                for o in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if targets:
                failed = s3.delete_objects(Bucket=name, Delete={"Objects": targets}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _create_bucket(ctx) -> str:
    """Create a tagged destination bucket and register its teardown."""
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-fh-dst-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda n=name: _empty_and_delete_bucket(s3, n))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": _TAGS})
    return name


def _template(bucket: str, source_from_kinesis: bool) -> str:
    """A Role, a Kinesis stream and a DeliveryStream the stack owns throughout.

    DeliveryStreamType decides whether the stream reads from the Kinesis stream; the stream and
    its role stay in the template unchanged across the update, so only the delivery stream's
    properties change.
    """
    role_arn = {"Fn::GetAtt": ["Role", "Arn"]}
    kds_arn = {"Fn::GetAtt": ["Kds", "Arn"]}
    props = {"ExtendedS3DestinationConfiguration": {"BucketARN": f"arn:aws:s3:::{bucket}", "RoleARN": role_arn}}
    if source_from_kinesis:
        props["DeliveryStreamType"] = "KinesisStreamAsSource"
        props["KinesisStreamSourceConfiguration"] = {"KinesisStreamARN": kds_arn, "RoleARN": role_arn}
    else:
        props["DeliveryStreamType"] = "DirectPut"
    return json.dumps({
        "Resources": {
            "Role": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": _FIREHOSE_TRUST,
                    "Policies": [
                        {
                            "PolicyName": "delivery",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": _S3_ACTIONS + _KINESIS_ACTIONS,
                                        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*", kds_arn],
                                    }
                                ],
                            },
                        }
                    ],
                },
            },
            "Kds": {"Type": "AWS::Kinesis::Stream", "Properties": {"ShardCount": 1}},
            "Stream": {"Type": "AWS::KinesisFirehose::DeliveryStream", "Properties": props},
        },
        "Outputs": {
            "Name": {"Value": {"Ref": "Stream"}},
            "Arn": {"Value": {"Fn::GetAtt": ["Stream", "Arn"]}},
            "KdsArn": {"Value": kds_arn},
        },
    })


def _settle(cfn, stack: str) -> dict:
    return _poll_until(
        lambda: cfn.describe_stacks(StackName=stack)["Stacks"][0],
        lambda s: not s["StackStatus"].endswith("_IN_PROGRESS"),
        timeout_s=600, interval_s=5, description=f"stack {stack} settles",
    )


def _outputs(stack: dict) -> dict:
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _all_streams(fh) -> list:
    names, start = [], None
    while True:
        kw = {"Limit": 100}
        if start:
            kw["ExclusiveStartDeliveryStreamName"] = start
        page = fh.list_delivery_streams(**kw)
        names += page["DeliveryStreamNames"]
        if not page.get("HasMoreDeliveryStreams") or not page["DeliveryStreamNames"]:
            return names
        start = page["DeliveryStreamNames"][-1]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Changing DeliveryStreamType in a stack (Update requires: Replacement) replaces the stream:
    the update completes, Ref names a new KinesisStreamAsSource stream and the old one is deleted.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-kinesisfirehose-deliverystream.html
    """
    cfn = ctx.client("cloudformation")
    fh = ctx.client("firehose")
    bucket = _create_bucket(ctx)

    stack = ctx.unique_name("sim2real-fh-stk-")
    cfn.create_stack(
        StackName=stack,
        TemplateBody=_template(bucket, False),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )
    ctx.on_cleanup(lambda s=stack: (cfn.delete_stack(StackName=s), cfn.get_waiter("stack_delete_complete").wait(StackName=s, WaiterConfig={"Delay": 2, "MaxAttempts": 150})))
    created = _settle(cfn, stack)
    create_failed = [
        (e["LogicalResourceId"], e.get("ResourceStatusReason"))
        for e in cfn.describe_stack_events(StackName=stack)["StackEvents"]
        if e["ResourceStatus"] == "CREATE_FAILED"
    ]
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"create ended {created['StackStatus']!r}; failures {create_failed[:2]!r}"
    )
    old = _outputs(created)["Name"]

    cfn.update_stack(
        StackName=stack,
        TemplateBody=_template(bucket, True),
        Capabilities=["CAPABILITY_IAM"],
    )
    updated = _settle(cfn, stack)
    update_failed = [
        (e["LogicalResourceId"], e.get("ResourceStatusReason"))
        for e in cfn.describe_stack_events(StackName=stack)["StackEvents"]
        if e["ResourceStatus"] == "UPDATE_FAILED"
    ]
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"changing DeliveryStreamType ended {updated['StackStatus']!r}; failures {update_failed[:2]!r}"
    )
    outputs = _outputs(updated)
    new = outputs["Name"]
    assert new != old, f"Ref still names {old!r}; a replacement mints a new physical name"
    desc = fh.describe_delivery_stream(DeliveryStreamName=new)["DeliveryStreamDescription"]
    assert desc["DeliveryStreamType"] == "KinesisStreamAsSource", f"new stream type {desc['DeliveryStreamType']!r}"
    assert desc["Source"]["KinesisStreamSourceDescription"]["KinesisStreamARN"] == outputs["KdsArn"], desc.get("Source")
    _poll_until(
        lambda: [n for n in _all_streams(fh) if n == old], lambda left: not left,
        timeout_s=300, interval_s=5, description=f"replaced stream {old} removed",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

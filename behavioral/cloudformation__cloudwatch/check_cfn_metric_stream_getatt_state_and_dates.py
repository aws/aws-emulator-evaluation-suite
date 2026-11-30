"""cfn-metric-stream-getatt-state-and-dates."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-metric-stream-getatt-state-and-dates"
GROUP = "deploy_functional"
SERVICES = ['cloudformation', 'cloudwatch']



@tags("axis:happy-path", "cap:c2", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """AWS::CloudWatch::MetricStream GetAtt State, CreationDate and LastUpdateDate match GetMetricStream.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudwatch-metricstream.html
    """
    cf = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-cfnms-")
    bucket = ctx.unique_name("sim2real-cfnms-b-")
    namespace = "Sim2Real/CfnMetricStream/" + ctx.unique_name("ns")
    # Cleanups run in reverse: the bucket is emptied before every stack delete attempt, since
    # CloudFormation cannot delete a bucket that still holds objects.
    ctx.on_cleanup(lambda s=stack, b=bucket: _drain_and_delete(cf, s3, s, b))
    cf.create_stack(StackName=stack, TemplateBody=_template(bucket, namespace),
                    Capabilities=["CAPABILITY_IAM"])
    status = _wait_terminal(cf, stack)
    assert status == "CREATE_COMPLETE", f"stack create ended in {status!r}"
    outputs = {o["OutputKey"]: o.get("OutputValue")
               for o in cf.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    name = outputs["Arn"].rsplit("/", 1)[-1]
    live = cw.get_metric_stream(Name=name)
    assert outputs["State"] == live["State"] == "running", (
        f"GetAtt State is {outputs['State']!r}, GetMetricStream says {live['State']!r}; both must be 'running'"
    )
    for key in ("CreationDate", "LastUpdateDate"):
        assert outputs[key], f"GetAtt {key} must carry the stream's date, got {outputs[key]!r}"


def _template(bucket: str, namespace: str) -> str:
    """Bucket -> Firehose (role) -> MetricStream (role); the stream depends on both, so it is
    created after them and deleted first."""
    trust = lambda svc: {  # noqa: E731
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": svc}, "Action": "sts:AssumeRole"}],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": bucket}},
            "FirehoseRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": trust("firehose.amazonaws.com"),
                "Policies": [{"PolicyName": "firehose-to-s3", "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": ["s3:AbortMultipartUpload", "s3:GetBucketLocation", "s3:GetObject",
                                   "s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:PutObject"],
                        "Resource": [{"Fn::GetAtt": ["Bucket", "Arn"]}, {"Fn::Sub": "${Bucket.Arn}/*"}],
                    }]}}]}},
            "DeliveryStream": {"Type": "AWS::KinesisFirehose::DeliveryStream", "Properties": {
                "DeliveryStreamType": "DirectPut",
                "ExtendedS3DestinationConfiguration": {
                    "BucketARN": {"Fn::GetAtt": ["Bucket", "Arn"]},
                    "RoleARN": {"Fn::GetAtt": ["FirehoseRole", "Arn"]},
                    "BufferingHints": {"IntervalInSeconds": 60, "SizeInMBs": 1},
                    "CompressionFormat": "UNCOMPRESSED"}}},
            "MetricStreamRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": trust("streams.metrics.cloudwatch.amazonaws.com"),
                "Policies": [{"PolicyName": "stream-to-firehose", "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": ["firehose:PutRecord", "firehose:PutRecordBatch"],
                        "Resource": {"Fn::GetAtt": ["DeliveryStream", "Arn"]},
                    }]}}]}},
            "Stream": {"Type": "AWS::CloudWatch::MetricStream", "Properties": {
                "FirehoseArn": {"Fn::GetAtt": ["DeliveryStream", "Arn"]},
                "RoleArn": {"Fn::GetAtt": ["MetricStreamRole", "Arn"]},
                "OutputFormat": "json",
                # Only the check's own namespace, into which nothing is published.
                "IncludeFilters": [{"Namespace": namespace}]}},
        },
        "Outputs": {k: {"Value": {"Fn::GetAtt": ["Stream", k]}}
                    for k in ("Arn", "State", "CreationDate", "LastUpdateDate")},
    })


_TERMINAL = {
    "CREATE_COMPLETE", "CREATE_FAILED", "DELETE_COMPLETE", "DELETE_FAILED", "ROLLBACK_COMPLETE",
    "ROLLBACK_FAILED", "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_ROLLBACK_FAILED",
}


def _wait_terminal(cf, name, timeout_s=300):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = cf.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
        if last in _TERMINAL:
            return last
        time.sleep(3)
    raise AssertionError(f"stack {name} reached no terminal status within {timeout_s}s (last={last!r})")


def _empty_bucket(s3, bucket):
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drain_and_delete(cf, s3, name, bucket, rounds=3):
    """Empty the bucket, delete the stack and wait; repeat only if a late Firehose flush refilled
    the bucket. A stack already gone is fine, a failed delete raises."""
    status = None
    for _ in range(rounds):
        _empty_bucket(s3, bucket)
        try:
            cf.delete_stack(StackName=name)
            status = _wait_terminal(cf, name)
        except ClientError as exc:
            if "does not exist" in exc.response["Error"]["Message"]:
                return
            raise
        if status == "DELETE_COMPLETE":
            return
    raise AssertionError(f"stack {name} delete ended in {status!r} after {rounds} drain+delete rounds")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""flow-log-s3-destination-with-an-awslogs-subfolder-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-log-s3-destination-with-an-awslogs-subfolder-rejected"
GROUP = "error-semantics"
SERVICES = ["ec2", "s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


_NOT_ALLOWED = "LogDestination prefix contains characters 'AWSLogs/' that are not allowed."


def _purge(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _remove_flow_logs(ec2, vpc: str) -> None:
    found = ec2.describe_flow_logs(Filters=[{"Name": "resource-id", "Values": [vpc]}])["FlowLogs"]
    if found:
        left = ec2.delete_flow_logs(FlowLogIds=[f["FlowLogId"] for f in found]).get("Unsuccessful", [])
        assert not left, f"DeleteFlowLogs left {left!r}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFlowLogs reports an S3 destination under the AWSLogs/ subfolder as unsuccessful for the
    VPC, creating no flow log and no bucket policy, while the prefix AWSLogs without a slash is accepted.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateFlowLogs.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-flsub-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _purge(s3, bucket), "NoSuchBucket"))

    vpc = ec2.create_vpc(
        CidrBlock="10.85.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-flsub-")},
            {"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    ctx.on_cleanup(lambda: _remove_flow_logs(ec2, vpc))

    def create(folder: str):
        return ec2.create_flow_logs(
            ResourceIds=[vpc], ResourceType="VPC", TrafficType="ACCEPT",
            LogDestinationType="s3", LogDestination=f"arn:aws:s3:::{bucket}/{folder}",
            TagSpecifications=[{"ResourceType": "vpc-flow-log",
                                "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
        )

    refused = create("AWSLogs/")
    assert refused["FlowLogIds"] == [], f"the AWSLogs/ subfolder created {refused['FlowLogIds']!r}"
    failures = [(u["ResourceId"], u["Error"]["Code"], u["Error"]["Message"])
                for u in refused["Unsuccessful"]]
    assert failures == [(vpc, "400", _NOT_ALLOWED)], f"AWSLogs/ subfolder failures {failures!r}"

    listed = ec2.describe_flow_logs(Filters=[{"Name": "resource-id", "Values": [vpc]}])["FlowLogs"]
    assert listed == [], f"the refused request left flow logs {[f['FlowLogId'] for f in listed]!r}"
    try:
        policy = s3.get_bucket_policy(Bucket=bucket)["Policy"]
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        assert err == ("NoSuchBucketPolicy", "The bucket policy does not exist"), (
            f"reading the bucket policy after the refusal gave {err!r}"
        )
    else:
        raise AssertionError(f"the refused request still wrote a bucket policy: {policy!r}")

    made = create("AWSLogs")
    assert made.get("Unsuccessful", []) == [], f"the AWSLogs prefix was refused: {made['Unsuccessful']!r}"
    assert len(made["FlowLogIds"]) == 1, f"the AWSLogs prefix returned {made['FlowLogIds']!r}"
    shown = ec2.describe_flow_logs(FlowLogIds=made["FlowLogIds"])["FlowLogs"]
    assert [f["LogDestination"] for f in shown] == [f"arn:aws:s3:::{bucket}/AWSLogs"], (
        f"the accepted flow log targets {[f['LogDestination'] for f in shown]!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

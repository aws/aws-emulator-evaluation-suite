"""s3-flow-log-with-an-unlisted-file-format-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-flow-log-with-an-unlisted-file-format-rejected"
GROUP = "flow-log-delivery-layout"
SERVICES = ["ec2", "s3"]


def _wait_for(ctx, read, ok, label: str, ceiling_s: float):
    """Read until ``ok(value)``; raise with the last value once the ceiling or the budget is spent."""
    left = ctx.time_left()
    span = ceiling_s if left is None else max(5.0, min(ceiling_s, left - 30.0))
    stop = time.monotonic() + span
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label} did not happen within {span:.0f}s; last read {value!r}")
        time.sleep(2)


def _ignore_missing(undo, *gone: str):
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return call


def _refused(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Empty and delete: log delivery writes a folder object once the flow log is accepted."""
    for attempt in range(6):
        pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for key in [o["Key"] for page in pages for o in page.get("Contents", [])]:
            s3.delete_object(Bucket=bucket, Key=key)
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _spec(kind: str, label: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]


def _delivery_grants(s3, bucket: str) -> list:
    """The PutObject resources the bucket policy grants, or [] while the bucket has no policy."""
    try:
        doc = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucketPolicy":
            return []
        raise
    return sorted(st["Resource"] for st in doc.get("Statement", [])
                  if st.get("Action") == "s3:PutObject")


def _subnet_flow_logs(ec2, subnet: str) -> list:
    pages = ec2.get_paginator("describe_flow_logs").paginate(
        Filters=[{"Name": "resource-id", "Values": [subnet]}])
    return [f["FlowLogId"] for page in pages for f in page["FlowLogs"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An S3 flow log whose FileFormat is neither plain-text nor parquet is refused before any
    flow log or bucket-policy grant exists; the same request with parquet is accepted and granted.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-s3-path.html
    """
    ec2, s3 = ctx.client("ec2"), ctx.client("s3")
    label = ctx.unique_name("sim2real-xsvc-flfmt-")

    bucket = label.lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))

    vpc = ec2.create_vpc(CidrBlock="10.98.0.0/16",
                         TagSpecifications=_spec("vpc", label))["Vpc"]["VpcId"]
    ctx.on_cleanup(_ignore_missing(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.98.4.0/24",
                               TagSpecifications=_spec("subnet", label))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_ignore_missing(lambda: ec2.delete_subnet(SubnetId=subnet),
                                   "InvalidSubnetID.NotFound"))

    def request(file_format: str):
        return ec2.create_flow_logs(
            ResourceType="Subnet", ResourceIds=[subnet], TrafficType="REJECT",
            LogDestinationType="s3", LogDestination=f"arn:aws:s3:::{bucket}/fmt/",
            DestinationOptions={"FileFormat": file_format, "HiveCompatiblePartitions": True,
                                "PerHourPartition": False},
            TagSpecifications=_spec("vpc-flow-log", label))

    got = _refused(lambda: request("csv"))
    assert got == ("InvalidParameterValue", "1 validation error detected: Value 'csv' at "
                   "'destinationOptions.fileFormat' has an invalid format"), (
        f"FileFormat 'csv' drew {got!r}")
    assert _subnet_flow_logs(ec2, subnet) == [], "the refused request still created a flow log"
    assert _delivery_grants(s3, bucket) == [], (
        "the refused request still granted log delivery on the bucket")

    accepted = request("parquet")
    assert accepted.get("Unsuccessful", []) == [], (
        f"the parquet flow log was refused: {accepted['Unsuccessful']!r}")
    flow_id = accepted["FlowLogIds"][0]
    ctx.on_cleanup(_ignore_missing(lambda: ec2.delete_flow_logs(FlowLogIds=[flow_id]),
                                   "InvalidFlowLogId.NotFound"))
    assert re.fullmatch(r"fl-[0-9a-f]{8,17}", flow_id), (
        f"the flow log id ({len(flow_id)} characters) is not of the form fl-<hex>")
    ctx.on_cleanup(_ignore_missing(lambda: s3.delete_bucket_policy(Bucket=bucket), "NoSuchBucket"))

    listed = _wait_for(ctx, lambda: _subnet_flow_logs(ec2, subnet), lambda ids: flow_id in ids,
                       "the parquet flow log listing on its subnet", 120)
    assert listed == [flow_id], f"the subnet lists flow logs {listed!r}, expected only {flow_id!r}"
    grants = _wait_for(ctx, lambda: _delivery_grants(s3, bucket), bool,
                       "the delivery grant on the bucket policy", 120)
    want = f"arn:aws:s3:::{bucket}/fmt/AWSLogs/aws-account-id={ctx.account}/*"
    assert grants == [want], f"the bucket policy grants PutObject on {grants!r}, expected {want!r}"

    # Once the parquet control has landed, the refused csv request still left nothing behind.
    later = _delivery_grants(s3, bucket)
    assert later == [want], f"the bucket policy now grants PutObject on {later!r}, expected {want!r}"
    formats = [(f["FlowLogId"], f.get("DestinationOptions", {}).get("FileFormat"))
               for f in ec2.describe_flow_logs(
                   Filters=[{"Name": "resource-id", "Values": [subnet]}])["FlowLogs"]]
    assert formats == [(flow_id, "parquet")], (
        f"the subnet lists flow logs {formats!r}, expected only the parquet one {flow_id!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

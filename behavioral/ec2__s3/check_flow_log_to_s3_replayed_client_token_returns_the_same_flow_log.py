"""flow-log-to-s3-replayed-client-token-returns-the-same-flow-log."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-log-to-s3-replayed-client-token-returns-the-same-flow-log"
GROUP = "idempotency"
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


_DUPLICATE = "Error. There is an existing Flow Log with the same configuration and log destination."


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; a success raises with what it returned."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, but it returned {answer!r}")


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _delivery_policy(s3, bucket: str) -> dict:
    """The bucket policy CreateFlowLogs attached, parsed from S3's own read."""
    return json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])


def _drop_flow_logs(ec2, vpc: str) -> None:
    """Delete every flow log on the check's own VPC, then confirm none is listed."""
    ids = [f["FlowLogId"] for f in ec2.describe_flow_logs(
        Filters=[{"Name": "resource-id", "Values": [vpc]}])["FlowLogs"]]
    if ids:
        failed = ec2.delete_flow_logs(FlowLogIds=ids).get("Unsuccessful", [])
        assert not failed, f"DeleteFlowLogs left {failed!r}"


def _flow_logs_on(ec2, vpc: str, want: int) -> list:
    """The VPC's flow logs once ``want`` are listed; a bounded poll, since the list can trail a write."""
    deadline = time.monotonic() + 60
    while True:
        logs = ec2.describe_flow_logs(Filters=[{"Name": "resource-id", "Values": [vpc]}])["FlowLogs"]
        if len(logs) >= want:
            return logs
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(logs)} flow logs listed on the VPC after 60s, expected {want}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateFlowLogs echoes the request's ClientToken, and replaying the identical request with that
    token returns the same flow log id, creates no second flow log on the VPC and leaves the
    destination bucket's log-delivery policy as the first create wrote it.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-s3-permissions.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-fltoken-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))

    vpc = ec2.create_vpc(
        CidrBlock="10.83.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-fltoken-")},
            {"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    ctx.on_cleanup(lambda: _drop_flow_logs(ec2, vpc))

    token = f"fl-{uuid.uuid4()}"
    request = dict(
        ResourceIds=[vpc], ResourceType="VPC", TrafficType="ALL",
        LogDestinationType="s3", LogDestination=f"arn:aws:s3:::{bucket}/vpc-traffic/",
        ClientToken=token,
        TagSpecifications=[{"ResourceType": "vpc-flow-log",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )
    first = ec2.create_flow_logs(**request)
    assert first.get("Unsuccessful", []) == [], f"first create was refused: {first['Unsuccessful']!r}"
    assert first["ClientToken"] == token, f"ClientToken echoed {first.get('ClientToken')!r}, sent {token!r}"
    assert len(first["FlowLogIds"]) == 1, f"FlowLogIds {first['FlowLogIds']!r}, expected one id"
    flow_id = first["FlowLogIds"][0]
    assert re.fullmatch(r"fl-[0-9a-f]{17}", flow_id), f"flow log id {flow_id!r} has the wrong form"

    granted = _delivery_policy(s3, bucket)
    actions = sorted(s["Action"] for s in granted["Statement"])
    assert actions == ["s3:GetBucketAcl", "s3:PutObject"], (
        f"the bucket policy after the first create grants actions {actions!r}"
    )
    write = next(s for s in granted["Statement"] if s["Action"] == "s3:PutObject")
    assert write["Principal"] == {"Service": "delivery.logs.amazonaws.com"}, (
        f"the delivery write statement names principal {write['Principal']!r}"
    )
    want_resource = f"arn:aws:s3:::{bucket}/vpc-traffic/AWSLogs/{ctx.account}/*"
    assert write["Resource"] == want_resource, (
        f"the delivery write statement grants {write['Resource']!r}, expected the requested prefix "
        "under AWSLogs/<account>/"
    )

    again = ec2.create_flow_logs(**request)
    assert again.get("Unsuccessful", []) == [], f"replay was refused: {again['Unsuccessful']!r}"
    assert again["ClientToken"] == token, f"replay echoed ClientToken {again.get('ClientToken')!r}"
    assert again["FlowLogIds"] == [flow_id], (
        f"replay returned {again['FlowLogIds']!r}, expected the first call's id only"
    )

    logs = _flow_logs_on(ec2, vpc, 1)
    assert [f["FlowLogId"] for f in logs] == [flow_id], (
        f"VPC lists flow logs {[f['FlowLogId'] for f in logs]!r}, expected exactly the one created"
    )
    log = logs[0]
    assert log["LogDestinationType"] == "s3", f"destination type {log['LogDestinationType']!r}"
    assert log["LogDestination"] == f"arn:aws:s3:::{bucket}/vpc-traffic/", (
        f"destination {log['LogDestination']!r} is not the requested bucket prefix"
    )
    assert log["FlowLogStatus"] == "ACTIVE", f"flow log status {log['FlowLogStatus']!r}"

    # A fresh token with the same configuration is a new request, refused as a duplicate.
    code, message = _refusal(
        lambda: ec2.create_flow_logs(**{**request, "ClientToken": f"fl-{uuid.uuid4()}"})
    )
    assert (code, message) == ("FlowLogAlreadyExists", _DUPLICATE), (
        f"a fresh token with the same configuration gave {(code, message)!r}"
    )
    listed = [f["FlowLogId"] for f in _flow_logs_on(ec2, vpc, 1)]
    assert listed == [flow_id], f"after the refused duplicate the VPC lists {listed!r}"
    after = _delivery_policy(s3, bucket)
    assert after == granted, (
        f"the replay and the refused duplicate changed the bucket policy to {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""describe-flow-logs-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-flow-logs-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["ec2"]

_UNISSUED = "c2ltMnJlYWwtbmV2ZXItaXNzdWVk"
_EXPECTED_CODE = "InvalidParameter"
_EXPECTED_MESSAGE = "NextToken is not valid."
_GONE = frozenset({"InvalidFlowLogId.NotFound"})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _drop_flow_log(ec2, flow_log_id: str) -> None:
    """DeleteFlowLogs reports a failure inside a 200, so an entry other than not-found raises."""
    unsuccessful = ec2.delete_flow_logs(FlowLogIds=[flow_log_id]).get("Unsuccessful", [])
    stuck = [e for e in unsuccessful if e["Error"]["Code"] not in _GONE]
    if stuck:
        raise AssertionError(f"deleting flow log {flow_log_id!r} failed: {stuck!r}")


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeFlowLogs refuses a NextToken it never issued, while the token it did issue
    resumes the listing at the flow log the first page left out.
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    label = ctx.unique_name("sim2real-fl-token-")
    tagged = lambda kind: [  # noqa: E731
        {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}
    ]
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = label.lower()
    bucket_kw = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # S3 refuses a us-east-1 LocationConstraint
        bucket_kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**bucket_kw)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": label}]})

    vpc = ec2.create_vpc(CidrBlock="10.42.0.0/24", TagSpecifications=tagged("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc), f"unexpected VPC id shape {vpc!r}"

    own = set()
    for traffic in ("ACCEPT", "REJECT"):
        resp = ec2.create_flow_logs(
            ResourceIds=[vpc], ResourceType="VPC", TrafficType=traffic,
            LogDestinationType="s3",
            LogDestination=f"arn:{partition}:s3:::{bucket}/{traffic.lower()}/",
            TagSpecifications=tagged("vpc-flow-log"),
        )
        for fid in resp.get("FlowLogIds", []):
            ctx.on_cleanup(lambda f=fid: _drop_flow_log(ec2, f))
        assert resp.get("Unsuccessful", []) == [] and len(resp.get("FlowLogIds", [])) == 1, (
            f"CreateFlowLogs for {traffic} answered {resp.get('FlowLogIds')!r} / {resp.get('Unsuccessful')!r}"
        )
        assert re.fullmatch(r"fl-[0-9a-f]+", resp["FlowLogIds"][0]), f"bad flow log id {resp['FlowLogIds']!r}"
        own.add(resp["FlowLogIds"][0])

    scope = [{"Name": "resource-id", "Values": [vpc]}]
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 60.0)))
    while True:
        first = ec2.describe_flow_logs(Filter=scope, MaxResults=1)
        listed = {f["FlowLogId"] for f in ec2.describe_flow_logs(Filter=scope)["FlowLogs"]}
        if listed == own and first.get("NextToken"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the VPC listed {sorted(listed)!r}, expected {sorted(own)!r}")
        time.sleep(2)

    issued = first["NextToken"]
    assert isinstance(issued, str) and issued and issued != _UNISSUED, f"unexpected token {issued!r}"
    code, message = _refusal(
        lambda: ec2.describe_flow_logs(Filter=scope, MaxResults=1, NextToken=_UNISSUED)
    )
    assert (code, message) == (_EXPECTED_CODE, _EXPECTED_MESSAGE), (
        f"an unissued NextToken gave {(code, message)!r}, expected {(_EXPECTED_CODE, _EXPECTED_MESSAGE)!r}"
    )

    page_one = [f["FlowLogId"] for f in first["FlowLogs"]]
    rest: list[str] = []
    token = issued
    for _ in range(8):
        resumed = ec2.describe_flow_logs(Filter=scope, MaxResults=1, NextToken=token)
        rest.extend(f["FlowLogId"] for f in resumed["FlowLogs"])
        token = resumed.get("NextToken")
        if not token:
            break
    else:
        raise AssertionError(f"paging from the issued token never ended; collected {rest!r}")
    assert sorted(page_one + rest) == sorted(own), (
        f"the issued token resumed with {rest!r} after {page_one!r}; the VPC holds {sorted(own)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""describe-flow-logs-single-item-pages-concatenate-to-the-unpaged-set."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-flow-logs-single-item-pages-concatenate-to-the-unpaged-set"
GROUP = "pagination"
SERVICES = ["ec2"]

_TRAFFIC_TYPES = ("ACCEPT", "REJECT", "ALL")
_PAGE_SIZE = 1
_FLOW_LOG_GONE = frozenset({"InvalidFlowLogId.NotFound"})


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


def _delete_flow_log(ec2, flow_log_id: str) -> None:
    """DeleteFlowLogs reports a failure inside a 200, so an entry other than not-found raises."""
    failed = ec2.delete_flow_logs(FlowLogIds=[flow_log_id]).get("Unsuccessful", [])
    left = [e for e in failed if e["Error"]["Code"] not in _FLOW_LOG_GONE]
    if left:
        raise AssertionError(f"deleting flow log {flow_log_id!r} failed: {left!r}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _own_flow_logs(ec2, vpc_id: str, want: set, budget_s: float) -> list:
    """The unpaged answer for the VPC, polled until every created flow log is listed."""
    deadline = time.monotonic() + budget_s
    while True:
        logs = ec2.describe_flow_logs(
            Filter=[{"Name": "resource-id", "Values": [vpc_id]}]
        )["FlowLogs"]
        if want <= {f["FlowLogId"] for f in logs}:
            return logs
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s:.0f}s the unpaged list held {sorted(f['FlowLogId'] for f in logs)!r}, "
                f"expected all of {sorted(want)!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeFlowLogs paged one item at a time returns pages whose concatenation is exactly the
    unpaged list for the VPC, each flow log once with the traffic type it was created with.
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    scenario = ctx.unique_name("sim2real-fl-pages-")
    tag_spec = lambda kind: [  # noqa: E731
        {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": scenario},
                                        {"Key": "Name", "Value": scenario}]}
    ]
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = scenario.lower()
    create_kw = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # S3 refuses a us-east-1 LocationConstraint
        create_kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_kw)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": scenario}]})

    vpc_id = ec2.create_vpc(CidrBlock="10.41.0.0/24", TagSpecifications=tag_spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"unexpected VPC id shape {vpc_id!r}"

    created: dict[str, str] = {}
    for traffic in _TRAFFIC_TYPES:
        resp = ec2.create_flow_logs(
            ResourceIds=[vpc_id],
            ResourceType="VPC",
            TrafficType=traffic,
            LogDestinationType="s3",
            LogDestination=f"arn:{partition}:s3:::{bucket}/{traffic.lower()}/",
            TagSpecifications=tag_spec("vpc-flow-log"),
        )
        ids = resp.get("FlowLogIds", [])
        for fl_id in ids:
            ctx.on_cleanup(lambda fid=fl_id: _delete_flow_log(ec2, fid))
        assert resp.get("Unsuccessful", []) == [], (
            f"CreateFlowLogs for {traffic} reported failures: {resp.get('Unsuccessful')!r}"
        )
        assert len(ids) == 1 and re.fullmatch(r"fl-[0-9a-f]+", ids[0]), (
            f"CreateFlowLogs for {traffic} returned ids {ids!r}, expected one fl- id"
        )
        created[ids[0]] = traffic

    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 60.0))
    unpaged = _own_flow_logs(ec2, vpc_id, set(created), budget)
    unpaged_ids = [f["FlowLogId"] for f in unpaged]
    assert sorted(unpaged_ids) == sorted(created), (
        f"the unpaged list for the VPC held {sorted(unpaged_ids)!r}, expected {sorted(created)!r}"
    )

    pages: list[list[dict]] = []
    token = None
    for _ in range(3 * len(created) + 3):
        kw = {"Filter": [{"Name": "resource-id", "Values": [vpc_id]}], "MaxResults": _PAGE_SIZE}
        if token:
            kw["NextToken"] = token
        resp = ec2.describe_flow_logs(**kw)
        pages.append(resp["FlowLogs"])
        token = resp.get("NextToken")
        if not token:
            break
    else:
        raise AssertionError(f"paging never ended; pages so far {[len(p) for p in pages]!r}")

    sizes = [len(p) for p in pages]
    assert all(n <= _PAGE_SIZE for n in sizes), (
        f"a page held more than MaxResults={_PAGE_SIZE} item(s): page sizes {sizes!r}"
    )
    paged_ids = [f["FlowLogId"] for p in pages for f in p]
    assert len(paged_ids) == len(set(paged_ids)), f"a flow log appeared on two pages: {paged_ids!r}"
    assert sorted(paged_ids) == sorted(unpaged_ids), (
        f"the pages concatenate to {sorted(paged_ids)!r}, the unpaged list is {sorted(unpaged_ids)!r}"
    )
    seen = {f["FlowLogId"]: (f["ResourceId"], f["TrafficType"]) for p in pages for f in p}
    expected = {fid: (vpc_id, traffic) for fid, traffic in created.items()}
    assert seen == expected, f"paged items carried (resource, traffic) {seen!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

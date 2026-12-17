"""flow-log-to-a-bucket-whose-policy-has-no-room-for-delivery-grants-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-log-to-a-bucket-whose-policy-has-no-room-for-delivery-grants-rejected"
GROUP = "flow-logs"
SERVICES = ["ec2"]

# S3 caps a bucket policy at 20 KB; the padded policy leaves less room than the delivery grants need.
_POLICY_CAP_BYTES = 20 * 1024
_HEADROOM_BYTES = 200


def _shaped(value, prefix: str) -> str:
    """``value`` when it has the documented ``<prefix>-<hex>`` id form; raises otherwise."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[0-9a-f]{{8,17}}", value), (
        f"expected a {prefix}- id, got {value!r}"
    )
    return value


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


def _dump(policy: dict) -> str:
    return json.dumps(policy, separators=(",", ":"))


def _own_read_policy(account: str, bucket: str, areas: int) -> dict:
    """One own-account read grant whose Resource lists ``areas`` distinct prefixes."""
    resources = [f"arn:aws:s3:::{bucket}/reserved/area-{n:04d}/*" for n in range(areas)]
    statement = {
        "Sid": "OwnReadReservedAreas",
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "s3:GetObject",
        "Resource": resources,
    }
    return {"Version": "2012-10-17", "Statement": [statement]}


def _padded_policy(account: str, bucket: str) -> dict:
    """The own-read grant with the most prefixes that stays within the headroom under the cap."""
    areas = 1
    while len(_dump(_own_read_policy(account, bucket, areas + 1)).encode()) <= (
        _POLICY_CAP_BYTES - _HEADROOM_BYTES
    ):
        areas += 1
    return _own_read_policy(account, bucket, areas)


def _flow_logs_on(ec2, vpc_id: str) -> list[dict]:
    pages = ec2.get_paginator("describe_flow_logs").paginate(
        Filters=[{"Name": "resource-id", "Values": [vpc_id]}]
    )
    return [fl for page in pages for fl in page["FlowLogs"]]


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    keys = [{"Key": o["Key"]} for page in pages for o in page.get("Contents", [])]
    for start in range(0, len(keys), 1000):
        s3.delete_objects(Bucket=bucket, Delete={"Objects": keys[start:start + 1000]})
    s3.delete_bucket(Bucket=bucket)


def _wait_flow_logs_gone(ec2, vpc_id: str, budget_s: float = 60.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        left = _flow_logs_on(ec2, vpc_id)
        if not left:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(left)} flow log(s) still on the VPC after {budget_s}s")
        time.sleep(2)


def _listed_until(ec2, vpc_id: str, done, budget_s: float = 60.0) -> list[dict]:
    """DescribeFlowLogs on the VPC, re-read every 2 s until ``done(flow_logs)`` holds."""
    deadline = time.monotonic() + budget_s
    while True:
        listed = _flow_logs_on(ec2, vpc_id)
        if done(listed):
            return listed
        if time.monotonic() > deadline:
            raise AssertionError(f"DescribeFlowLogs on the VPC still lists {listed!r} after {budget_s}s")
        time.sleep(2)


def _stays_empty(ec2, vpc_id: str, reads: int = 3) -> list[dict]:
    """The flow logs seen over ``reads`` consecutive reads 2 s apart; empty when none ever appeared."""
    seen: list[dict] = []
    for i in range(reads):
        seen.extend(_flow_logs_on(ec2, vpc_id))
        if i < reads - 1:
            time.sleep(2)
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A flow log to S3 whose delivery grants would push the bucket policy past its 20 KB normalized
    cap is refused for the VPC inside a 200 answer, creates no flow log and leaves the policy as it
    was; once the policy is trimmed, the identical request succeeds and the grants are added.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-troubleshooting.html
    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-s3-permissions.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = _shaped(ec2.create_vpc(
        CidrBlock="10.71.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"], "vpc")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    bucket = ctx.unique_name("sim2real-fl-full-").lower()
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})

    full = _padded_policy(ctx.account, bucket)
    s3.put_bucket_policy(Bucket=bucket, Policy=_dump(full))
    stored_before = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert len(stored_before["Statement"]) == 1, (
        f"the padded policy stored {len(stored_before['Statement'])} statements, expected 1"
    )

    destination = f"arn:aws:s3:::{bucket}"
    request = {
        "ResourceIds": [vpc_id],
        "ResourceType": "VPC",
        "TrafficType": "ALL",
        "LogDestinationType": "s3",
        "LogDestination": destination,
        "TagSpecifications": [{"ResourceType": "vpc-flow-log", "Tags": tag}],
    }
    # Registered before any create: a flow log the refused call wrongly made is still removed.
    ctx.on_cleanup(lambda: _delete_flow_logs(ec2, vpc_id))

    refused = ec2.create_flow_logs(**request)
    assert refused.get("FlowLogIds") == [], (
        f"a flow log to a bucket with no policy room was created: {refused.get('FlowLogIds')!r}"
    )
    expected_error = {
        "Code": "400",
        "Message": (
            f"Failed to set permission for LogDestination: {bucket} due to MalformedPolicy: "
            f"Normalized policy document exceeds the maximum allowed size of {_POLICY_CAP_BYTES} bytes"
        ),
    }
    got = [(u.get("ResourceId"), u.get("Error")) for u in refused.get("Unsuccessful") or []]
    assert got == [(vpc_id, expected_error)], (
        f"expected the VPC refused with {expected_error!r}, Unsuccessful was {got!r}"
    )

    seen = _stays_empty(ec2, vpc_id)
    assert seen == [], f"the refused request left {len(seen)} flow log(s) on the VPC: {seen!r}"
    stored_after = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert stored_after == stored_before, (
        f"the refused request changed the bucket policy: {len(stored_before['Statement'])} -> "
        f"{len(stored_after['Statement'])} statements"
    )

    trimmed = _own_read_policy(ctx.account, bucket, 4)
    s3.put_bucket_policy(Bucket=bucket, Policy=_dump(trimmed))

    resp = ec2.create_flow_logs(**request)
    assert resp.get("Unsuccessful") == [] and len(resp.get("FlowLogIds") or []) == 1, (
        f"the request after trimming the policy answered FlowLogIds={resp.get('FlowLogIds')!r} "
        f"Unsuccessful={resp.get('Unsuccessful')!r}"
    )
    flow_log_id = _shaped(resp["FlowLogIds"][0], "fl")
    listed = _listed_until(ec2, vpc_id, lambda fls: [fl["FlowLogId"] for fl in fls] == [flow_log_id])
    assert listed[0]["LogDestination"] == destination, (
        f"the flow log delivers to {listed[0]['LogDestination']!r}, expected the check's bucket"
    )

    granted = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])["Statement"]
    delivery = {
        st["Action"]: st["Resource"]
        for st in granted
        if st.get("Principal") == {"Service": "delivery.logs.amazonaws.com"}
    }
    expected_grants = {
        "s3:PutObject": f"{destination}/AWSLogs/{ctx.account}/*",
        "s3:GetBucketAcl": destination,
    }
    assert delivery == expected_grants, (
        f"the accepted flow log granted the delivery service {delivery!r}, expected {expected_grants!r}"
    )
    own = [st for st in granted if st.get("Sid") == "OwnReadReservedAreas"]
    assert len(own) == 1 and sorted(own[0]["Resource"]) == sorted(trimmed["Statement"][0]["Resource"]), (
        f"the trimmed own-read grant did not survive the delivery grants: {own!r}"
    )


def _delete_flow_logs(ec2, vpc_id: str) -> None:
    ids = [fl["FlowLogId"] for fl in _flow_logs_on(ec2, vpc_id)]
    if ids:
        resp = ec2.delete_flow_logs(FlowLogIds=ids)
        bad = resp.get("Unsuccessful") or []
        assert not bad, f"DeleteFlowLogs left {len(bad)} flow log(s): {bad!r}"
    _wait_flow_logs_gone(ec2, vpc_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

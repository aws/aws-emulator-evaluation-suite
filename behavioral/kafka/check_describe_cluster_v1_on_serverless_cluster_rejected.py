"""describe-cluster-v1-on-serverless-cluster-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-cluster-v1-on-serverless-cluster-rejected"
GROUP = "validation"
SERVICES = ["kafka"]

_SETTLE_WAIT_S = 1200
_GONE_WAIT_S = 1500
_NOT_FOR_SERVERLESS = ("BadRequestException", "This operation cannot be performed on serverless clusters.")
_ABSENT = ("NotFoundException", "The requested resource doesn’t exist.")


def _wait_budget(ctx, cap_s):
    """cap_s, shortened to what the runner still has left (a default when it reports none)."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(1.0, min(cap_s, left - 10.0))


def _wait_for(read, done, *, budget_s, what):
    """Read until done(value) holds, backing off from 2 s to 30 s; raise once budget_s is spent."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    value = None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _v2_state(msk, arn):
    """DescribeClusterV2's State, or "GONE" once it answers NotFoundException."""
    try:
        return msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "GONE"
        raise


def _refused(call):
    """(code, message) of the ClientError call() raises; an unexpected success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _retire(msk, arn):
    """Wait out CREATING, delete the cluster, then wait until DescribeClusterV2 no longer finds it."""
    state = _wait_for(
        lambda: _v2_state(msk, arn),
        lambda s: s in ("ACTIVE", "FAILED", "DELETING", "GONE"),
        budget_s=_SETTLE_WAIT_S,
        what=f"cluster {arn} reaching a deletable state",
    )
    if state in ("ACTIVE", "FAILED"):
        try:
            msk.delete_cluster(ClusterArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    _wait_for(
        lambda: _v2_state(msk, arn),
        lambda s: s == "GONE",
        budget_s=_GONE_WAIT_S,
        what=f"cluster {arn} disappearing",
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The v1 DescribeCluster refuses a serverless cluster ARN with BadRequestException, the ACTIVE
    cluster's and one never created alike, yet answers NotFoundException for a provisioned-form ARN
    never created; DescribeClusterV2 serves the serverless ARN before and after the refusal.

    Reference: https://docs.aws.amazon.com/msk/1.0/apireference/clusters-clusterarn.html
    Reference: https://docs.aws.amazon.com/MSK/2.0/APIReference/v2-clusters-clusterarn.html
    """
    msk = ctx.client("kafka")
    net = ctx.network()
    assert len(net.availability_zones) >= 2, (
        f"the network spans {len(net.availability_zones)} zone(s); a serverless VPC config needs 2"
    )
    name = ctx.unique_name("sim2real-mskv1-")
    arn = msk.create_cluster_v2(
        ClusterName=name,
        Serverless={
            "VpcConfigs": [{
                "SubnetIds": [net.subnets[az] for az in net.availability_zones[:2]],
                "SecurityGroupIds": [net.security_group_id],
            }],
            "ClientAuthentication": {"Sasl": {"Iam": {"Enabled": True}}},
        },
        Tags={"sim2real": CHECK},
    )["ClusterArn"]
    ctx.on_cleanup(lambda a=arn: _retire(msk, a))
    arn_shape = rf"arn:aws[a-z-]*:kafka:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(name)}/[0-9a-f][0-9a-z-]+"
    assert re.fullmatch(arn_shape, arn), f"CreateClusterV2 returned an ARN of unexpected shape: {arn!r}"

    settled = _wait_for(
        lambda: _v2_state(msk, arn),
        lambda s: s in ("ACTIVE", "FAILED"),
        budget_s=_wait_budget(ctx, _SETTLE_WAIT_S),
        what=f"serverless cluster {name} settling",
    )
    assert settled == "ACTIVE", f"serverless cluster settled in {settled!r}, expected ACTIVE"

    # Positive control: the v2 read serves the cluster.
    before = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]
    assert before["ClusterType"] == "SERVERLESS", f"DescribeClusterV2 ClusterType {before['ClusterType']!r}"
    assert before["ClusterName"] == name, f"DescribeClusterV2 ClusterName {before['ClusterName']!r}"

    # The serverless cluster's id ends in "-s<n>"; a provisioned cluster's ends in "-<n>". Build
    # one ARN of each form for a cluster never created.
    cluster_prefix = arn.rpartition("/")[0].rpartition("/")[0]
    suffix = arn.rpartition("-")[2]
    assert re.fullmatch(r"s[0-9]+", suffix), f"serverless cluster id suffix {suffix!r}, expected s<n>"
    absent_name = ctx.unique_name("sim2real-mskabsent-")
    absent_id = uuid.uuid4()
    absent_provisioned = f"{cluster_prefix}/{absent_name}/{absent_id}-{suffix[1:]}"
    absent_serverless = f"{cluster_prefix}/{absent_name}/{absent_id}-{suffix}"

    # Control: v1 serves the provisioned form, so an absent one is not found rather than refused.
    missing = _refused(lambda: msk.describe_cluster(ClusterArn=absent_provisioned))
    assert missing == _ABSENT, (
        f"DescribeCluster on a provisioned-form ARN never created: expected {_ABSENT!r}, got {missing!r}"
    )
    # The serverless form is refused before any lookup: an absent one gets the same refusal.
    unseen = _refused(lambda: msk.describe_cluster(ClusterArn=absent_serverless))
    assert unseen == _NOT_FOR_SERVERLESS, (
        f"DescribeCluster on a serverless-form ARN never created: expected {_NOT_FOR_SERVERLESS!r}, got {unseen!r}"
    )

    got = _refused(lambda: msk.describe_cluster(ClusterArn=arn))
    assert got == _NOT_FOR_SERVERLESS, f"DescribeCluster on a serverless cluster: expected {_NOT_FOR_SERVERLESS!r}, got {got!r}"

    # The refusal is about the API version, not the cluster: v2 still serves it unchanged.
    after = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]
    assert after["State"] == "ACTIVE", f"DescribeClusterV2 State {after['State']!r} after the v1 refusal"
    assert after["CurrentVersion"] == before["CurrentVersion"], (
        f"CurrentVersion moved from {before['CurrentVersion']!r} to {after['CurrentVersion']!r} on a read"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

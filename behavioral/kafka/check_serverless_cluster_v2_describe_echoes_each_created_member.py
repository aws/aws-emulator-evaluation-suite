"""serverless-cluster-v2-describe-echoes-each-created-member."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "serverless-cluster-v2-describe-echoes-each-created-member"
GROUP = "representation"
SERVICES = ["kafka"]

_ACTIVE_WAIT_S = 1200
_GONE_WAIT_S = 1500
_SETTLED = ("ACTIVE", "FAILED")


def _wait_budget(ctx, cap_s):
    """cap_s, shortened to what the runner still has left (a default when it reports none)."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(1.0, min(cap_s, left - 10.0))


def _cluster_state(msk, arn):
    """The cluster's State from DescribeClusterV2, or "GONE" once it answers NotFoundException."""
    try:
        return msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "GONE"
        raise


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


def _remove_cluster(ctx, msk, arn):
    """Wait out CREATING (DeleteCluster refuses it), delete, then wait until the cluster is gone."""
    state = _wait_for(
        lambda: _cluster_state(msk, arn),
        lambda s: s in _SETTLED or s in ("DELETING", "GONE"),
        budget_s=_ACTIVE_WAIT_S,
        what=f"cluster {arn} reaching a deletable state",
    )
    if state in _SETTLED:
        try:
            msk.delete_cluster(ClusterArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    _wait_for(
        lambda: _cluster_state(msk, arn),
        lambda s: s == "GONE",
        budget_s=_GONE_WAIT_S,
        what=f"cluster {arn} disappearing after DeleteCluster",
    )


def _arns_named(msk, name):
    """Every serverless cluster ARN ListClustersV2 pages through for this exact name filter."""
    found = []
    for page in msk.get_paginator("list_clusters_v2").paginate(
        ClusterNameFilter=name, ClusterTypeFilter="SERVERLESS"
    ):
        found.extend(c["ClusterArn"] for c in page["ClusterInfoList"] if c["ClusterName"] == name)
    return found


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeClusterV2 on a serverless cluster returns the name, VPC placement, IAM client
    authentication and tags CreateClusterV2 was given, member by member, and no Provisioned block.

    Reference: https://docs.aws.amazon.com/MSK/2.0/APIReference/v2-clusters.html
    """
    msk = ctx.client("kafka")
    net = ctx.network()
    assert len(net.availability_zones) >= 2, (
        f"the network spans {len(net.availability_zones)} zone(s); a serverless VPC config needs 2"
    )
    subnet_ids = [net.subnets[az] for az in net.availability_zones[:2]]
    sg_id = net.security_group_id
    name = ctx.unique_name("sim2real-mskecho-")
    given_tags = {"sim2real": CHECK, "purpose": "member-echo"}
    given_auth = {"Sasl": {"Iam": {"Enabled": True}}}

    created = msk.create_cluster_v2(
        ClusterName=name,
        Serverless={
            "VpcConfigs": [{"SubnetIds": subnet_ids, "SecurityGroupIds": [sg_id]}],
            "ClientAuthentication": given_auth,
        },
        Tags=given_tags,
    )
    arn = created["ClusterArn"]
    ctx.on_cleanup(lambda a=arn: _remove_cluster(ctx, msk, a))
    arn_shape = rf"arn:aws[a-z-]*:kafka:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(name)}/[0-9a-f][0-9a-z-]+"
    assert re.fullmatch(arn_shape, arn), f"CreateClusterV2 returned an ARN of unexpected shape: {arn!r}"
    assert created["ClusterName"] == name, f"CreateClusterV2 echoed ClusterName {created['ClusterName']!r}"
    assert created["ClusterType"] == "SERVERLESS", f"CreateClusterV2 ClusterType {created['ClusterType']!r}"
    assert created["State"] in ("CREATING", "ACTIVE"), f"CreateClusterV2 State {created['State']!r}"

    state = _wait_for(
        lambda: _cluster_state(msk, arn),
        lambda s: s in _SETTLED,
        budget_s=_wait_budget(ctx, _ACTIVE_WAIT_S),
        what=f"serverless cluster {name} settling",
    )
    assert state == "ACTIVE", f"serverless cluster settled in {state!r}, expected ACTIVE"

    info = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]
    assert info["ClusterArn"] == arn, "DescribeClusterV2 returned another cluster's ARN"
    assert info["ClusterName"] == name, f"DescribeClusterV2 ClusterName {info['ClusterName']!r}, expected {name!r}"
    assert info["ClusterType"] == "SERVERLESS", f"DescribeClusterV2 ClusterType {info['ClusterType']!r}"
    assert "Provisioned" not in info, f"a serverless cluster described a Provisioned block: {info['Provisioned']!r}"
    serverless = info["Serverless"]
    vpc_configs = serverless["VpcConfigs"]
    assert len(vpc_configs) == 1, f"expected the one VpcConfig given, DescribeClusterV2 returned {vpc_configs!r}"
    assert sorted(vpc_configs[0]["SubnetIds"]) == sorted(subnet_ids), (
        f"DescribeClusterV2 SubnetIds {vpc_configs[0]['SubnetIds']!r} differ from the {len(subnet_ids)} given"
    )
    assert vpc_configs[0]["SecurityGroupIds"] == [sg_id], (
        f"DescribeClusterV2 SecurityGroupIds {vpc_configs[0]['SecurityGroupIds']!r} differ from the one given"
    )
    assert serverless["ClientAuthentication"] == given_auth, (
        f"DescribeClusterV2 ClientAuthentication {serverless['ClientAuthentication']!r}, expected {given_auth!r}"
    )
    assert info["Tags"] == given_tags, f"DescribeClusterV2 Tags {info['Tags']!r}, expected {given_tags!r}"

    # Independent reads: the tagging API and the name-filtered listing see the same cluster.
    listed_tags = msk.list_tags_for_resource(ResourceArn=arn)["Tags"]
    assert listed_tags == given_tags, f"ListTagsForResource {listed_tags!r}, expected {given_tags!r}"
    listed = _wait_for(
        lambda: _arns_named(msk, name),
        lambda arns: arn in arns,
        budget_s=_wait_budget(ctx, 120),
        what=f"ListClustersV2 listing cluster {name}",
    )
    assert listed == [arn], f"ListClustersV2 for the unique name listed {len(listed)} cluster(s), expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

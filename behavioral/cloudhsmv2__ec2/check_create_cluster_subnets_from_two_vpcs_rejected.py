"""create-cluster-subnets-from-two-vpcs-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-subnets-from-two-vpcs-rejected"
GROUP = "cluster-network"
SERVICES = ["cloudhsmv2", "ec2"]

_CLUSTER_ID = re.compile(r"cluster-[2-7a-zA-Z]{11,16}")

_CIDR = "10.83.0.0/24"
_HALVES = ("10.83.0.0/25", "10.83.0.128/25")


def _listed(hsm, cluster_id):
    found = hsm.describe_clusters(Filters={"clusterIds": [cluster_id]})["Clusters"]
    return found[0] if found else None


def _until_state(hsm, cluster_id, wanted, budget_s):
    """Poll the cluster to one of ``wanted`` (unlisted counts as gone); raise at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        cluster = _listed(hsm, cluster_id)
        if cluster is None or cluster["State"] in wanted:
            return cluster
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster held {cluster['State']!r} past {budget_s}s")
        time.sleep(2)


def _clusters_in(hsm, vpc_id):
    pages = hsm.get_paginator("describe_clusters").paginate(Filters={"vpcIds": [vpc_id]})
    return {c["ClusterId"] for page in pages for c in page["Clusters"] if c["State"] != "DELETED"}


def _marked(hsm, cluster_ids, marker):
    """The clusters among ``cluster_ids`` tagged with ``marker``; one deleted meanwhile is skipped."""
    hits = set()
    for cid in sorted(cluster_ids):
        try:
            tag_list = hsm.list_tags(ResourceId=cid)["TagList"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "CloudHsmResourceNotFoundException":
                continue
            raise
        if {"Key": "sim2real", "Value": marker} in tag_list:
            hits.add(cid)
    return hits


def _drop_cluster(hsm, ec2, cluster_id, vpc_id):
    """Delete the cluster, wait for DELETED, then for its group to leave the VPC it was made in."""
    cluster = _until_state(hsm, cluster_id, {"UNINITIALIZED", "DELETED"}, 420)
    if cluster is not None and cluster["State"] != "DELETED":
        try:
            hsm.delete_cluster(ClusterId=cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "CloudHsmResourceNotFoundException":
                raise
        _until_state(hsm, cluster_id, {"DELETED"}, 420)
    name_filter = [{"Name": "vpc-id", "Values": [vpc_id]},
                   {"Name": "group-name", "Values": [f"cloudhsm-{cluster_id}-sg"]}]
    deadline = time.monotonic() + 180
    while ec2.describe_security_groups(Filters=name_filter)["SecurityGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError("the deleted cluster's security group stayed in the VPC for 180 s")
        time.sleep(2)


def _ec2_teardown(call, not_found):
    def undo():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != not_found:
                raise
    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster refuses subnets from two VPCs and creates nothing in either VPC, while two
    subnets of one VPC make a cluster placed in that VPC.
    """
    hsm = ctx.client("cloudhsmv2")
    ec2 = ctx.client("ec2")
    shared = ctx.network()
    zones = shared.availability_zones[:2]
    assert len(zones) == 2, f"expected two availability zones, got {zones!r}"
    marker = ctx.unique_name("sim2real-xsvc-vpcs-")

    vpc_id = ec2.create_vpc(
        CidrBlock=_CIDR,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": marker}, {"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_ec2_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    own = []
    for zone, cidr in zip(zones, _HALVES):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_ec2_teardown(lambda sid=subnet_id: ec2.delete_subnet(SubnetId=sid),
                                     "InvalidSubnetID.NotFound"))
        own.append(subnet_id)

    # The legal neighbour: both subnets from the check's own VPC.
    control_id = hsm.create_cluster(
        HsmType="hsm2m.medium", Mode="FIPS", SubnetIds=own,
        TagList=[{"Key": "sim2real", "Value": marker}],
    )["Cluster"]["ClusterId"]
    ctx.on_cleanup(lambda cid=control_id: _drop_cluster(hsm, ec2, cid, vpc_id), holds_earlier=True)
    assert _CLUSTER_ID.fullmatch(control_id), "CreateCluster returned an id not shaped cluster-<base32>"
    control = _until_state(hsm, control_id, {"UNINITIALIZED"}, 420)
    assert control is not None, "the control cluster left DescribeClusters before UNINITIALIZED"
    assert control["VpcId"] == vpc_id, "the control cluster reports a VPC other than its subnets'"
    assert control["SubnetMapping"] == dict(zip(zones, own)), (
        f"expected one own subnet per zone {zones!r}, got a mapping over {sorted(control['SubnetMapping'])!r}"
    )

    # Break one thing: the second subnet now comes from another VPC in the same zone.
    mixed = [own[0], shared.subnets[zones[1]]]
    try:
        accepted = hsm.create_cluster(
            HsmType="hsm2m.medium", Mode="FIPS", SubnetIds=mixed,
            TagList=[{"Key": "sim2real", "Value": marker}],
        )["Cluster"]["ClusterId"]
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda cid=accepted: _drop_cluster(hsm, ec2, cid, vpc_id))
        raise AssertionError("CreateCluster accepted subnets from two VPCs")
    assert refusal == (
        "CloudHsmInvalidRequestException", "All the subnets provided must be in the same VPC."
    ), f"unexpected refusal for subnets of two VPCs: {refusal!r}"

    in_own = _clusters_in(hsm, vpc_id)
    assert in_own == {control_id}, f"expected only the control in the own VPC, found {len(in_own)}"
    in_shared = _marked(hsm, _clusters_in(hsm, shared.vpc_id), marker)
    assert in_shared == set(), f"the refused request left {len(in_shared)} cluster(s) in the other VPC"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

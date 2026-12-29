"""cluster-security-group-admits-only-itself-on-hsm-ports-and-goes-with-cluster."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-security-group-admits-only-itself-on-hsm-ports-and-goes-with-cluster"
GROUP = "cluster-network"
SERVICES = ["cloudhsmv2", "ec2"]

_CLUSTER_ID = re.compile(r"cluster-[2-7a-zA-Z]{11,16}")

_HSM_PORTS = ("tcp", 2223, 2225)


def _one_cluster(hsm, cluster_id):
    """The cluster by id, or None once DescribeClusters no longer lists it."""
    found = hsm.describe_clusters(Filters={"clusterIds": [cluster_id]})["Clusters"]
    return found[0] if found else None


def _settle(hsm, cluster_id, wanted, budget_s):
    """Poll until the cluster reads one of ``wanted`` (or is unlisted); raise at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        cluster = _one_cluster(hsm, cluster_id)
        if cluster is None or cluster["State"] in wanted:
            return cluster
        if time.monotonic() > deadline:
            raise AssertionError(
                f"cluster stayed {cluster['State']!r} for {budget_s}s, wanted one of {sorted(wanted)!r}"
            )
        time.sleep(2)


def _remove_cluster(hsm, ec2, cluster_id, vpc_id):
    """Delete the cluster once deletable, wait for DELETED, then for its group to leave the VPC."""
    cluster = _settle(hsm, cluster_id, {"UNINITIALIZED", "DELETED"}, 420)
    if cluster is not None and cluster["State"] != "DELETED":
        try:
            hsm.delete_cluster(ClusterId=cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "CloudHsmResourceNotFoundException":
                raise
        _settle(hsm, cluster_id, {"DELETED"}, 420)
    by_name = [{"Name": "vpc-id", "Values": [vpc_id]},
               {"Name": "group-name", "Values": [f"cloudhsm-{cluster_id}-sg"]}]
    deadline = time.monotonic() + 180
    while ec2.describe_security_groups(Filters=by_name)["SecurityGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError("the deleted cluster's security group stayed in the VPC for 180 s")
        time.sleep(2)


def _remove_eni(ec2, eni_id):
    try:
        ec2.delete_network_interface(NetworkInterfaceId=eni_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidNetworkInterfaceID.NotFound":
            raise


def _rules(permissions):
    """Each rule as (protocol, from, to, group ids, cidrs) so the whole set compares at once."""
    return sorted(
        (
            p["IpProtocol"], p.get("FromPort"), p.get("ToPort"),
            tuple(sorted(g["GroupId"] for g in p.get("UserIdGroupPairs", []))),
            tuple(sorted(r["CidrIp"] for r in p.get("IpRanges", [])))
            + tuple(sorted(r["CidrIpv6"] for r in p.get("Ipv6Ranges", []))),
        )
        for p in permissions
    )


def _sg_refusal(ec2, group_id):
    """(code, message) DescribeSecurityGroups answers for ``group_id``; a listing raises."""
    try:
        got = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the group to be gone, DescribeSecurityGroups listed {len(got)}")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A new cluster gets an EC2 security group named for it in its VPC that only admits itself on
    TCP 2223-2225 both ways, which an ENI can carry, and the group is deleted with the cluster.

    Reference: https://docs.aws.amazon.com/cloudhsm/latest/userguide/configure-sg.html
    """
    hsm = ctx.client("cloudhsmv2")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    zones = net.availability_zones[:2]
    assert len(zones) == 2, f"expected two availability zones in the network, got {zones!r}"
    subnets = [net.subnets[z] for z in zones]

    created = hsm.create_cluster(
        HsmType="hsm2m.medium", Mode="FIPS", SubnetIds=subnets,
        TagList=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-xsvc-sg-")}],
    )["Cluster"]
    cluster_id = created["ClusterId"]
    ctx.on_cleanup(lambda cid=cluster_id: _remove_cluster(hsm, ec2, cid, net.vpc_id))
    assert _CLUSTER_ID.fullmatch(cluster_id), "CreateCluster returned an id not shaped cluster-<base32>"

    cluster = _settle(hsm, cluster_id, {"UNINITIALIZED"}, 420)
    assert cluster is not None, "the new cluster vanished from DescribeClusters before UNINITIALIZED"
    assert cluster["VpcId"] == net.vpc_id, "the cluster reports a VPC other than its subnets' VPC"
    group_id = cluster.get("SecurityGroup", "")
    assert group_id.startswith("sg-"), f"expected an sg- id on the cluster, got {group_id!r}"

    group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    assert group["GroupName"] == f"cloudhsm-{cluster_id}-sg", (
        f"expected the group named after the cluster, got a name of length {len(group['GroupName'])}"
    )
    assert group["Description"] == f"Security group for CloudHSM cluster {cluster_id}", (
        "the group's description does not name its cluster"
    )
    assert group["VpcId"] == net.vpc_id, "the cluster's group sits in another VPC"
    own_only = [(*_HSM_PORTS, (group_id,), ())]
    assert _rules(group["IpPermissions"]) == own_only, (
        f"expected one inbound rule, TCP 2223-2225 from the group itself; got "
        f"{[(r[0], r[1], r[2], len(r[3]), r[4]) for r in _rules(group['IpPermissions'])]!r}"
    )
    assert _rules(group["IpPermissionsEgress"]) == own_only, (
        f"expected one outbound rule, TCP 2223-2225 to the group itself; got "
        f"{[(r[0], r[1], r[2], len(r[3]), r[4]) for r in _rules(group['IpPermissionsEgress'])]!r}"
    )

    # A client joins the cluster by carrying its group; an ENI is the smallest such carrier.
    eni = ec2.create_network_interface(
        SubnetId=subnets[0], Groups=[group_id], Description="sim2real-xsvc client of cluster group",
        TagSpecifications=[{"ResourceType": "network-interface",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["NetworkInterface"]
    eni_id = eni["NetworkInterfaceId"]
    ctx.on_cleanup(lambda nid=eni_id: _remove_eni(ec2, nid))
    by_eni = [{"Name": "network-interface-id", "Values": [eni_id]}]
    deadline = time.monotonic() + 60
    while not (listed := ec2.describe_network_interfaces(Filters=by_eni)["NetworkInterfaces"]):
        if time.monotonic() > deadline:
            raise AssertionError("the new ENI never appeared in DescribeNetworkInterfaces")
        time.sleep(2)
    carried = listed[0]
    assert [g["GroupId"] for g in carried["Groups"]] == [group_id], (
        f"expected the ENI to carry only the cluster's group, it carries {len(carried['Groups'])}"
    )
    _remove_eni(ec2, eni_id)
    by_group = [{"Name": "group-id", "Values": [group_id]}]
    deadline = time.monotonic() + 60
    while holders := ec2.describe_network_interfaces(Filters=by_group)["NetworkInterfaces"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(holders)} interface(s) stayed in the cluster's group for 60 s")
        time.sleep(2)

    deleting = hsm.delete_cluster(ClusterId=cluster_id)["Cluster"]
    assert deleting["State"] == "DELETE_IN_PROGRESS", (
        f"expected DeleteCluster to answer DELETE_IN_PROGRESS, got {deleting['State']!r}"
    )
    final = _settle(hsm, cluster_id, {"DELETED"}, 420)
    assert final is None or final["State"] == "DELETED", "the cluster never reached DELETED"

    # The service removes its group after the cluster is gone; wait for that, bounded.
    deadline = time.monotonic() + 180
    by_id = [{"Name": "group-id", "Values": [group_id]}]
    while ec2.describe_security_groups(Filters=by_id)["SecurityGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError("the cluster's security group outlived the deleted cluster by 180 s")
        time.sleep(2)
    code, message = _sg_refusal(ec2, group_id)
    assert code == "InvalidGroup.NotFound", f"a deleted cluster's group answered {code!r}"
    assert message == f"The security group '{group_id}' does not exist", (
        f"the not-found answer carried a {len(message)}-character message other than expected"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

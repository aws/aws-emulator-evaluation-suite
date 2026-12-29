"""tag-resources-unknown-cluster-fails-its-entry-only-rejected."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resources-unknown-cluster-fails-its-entry-only-rejected"
GROUP = "cluster-tagging"
SERVICES = ["cloudhsmv2", "resourcegroupstaggingapi"]

_CLUSTER_ID = re.compile(r"cluster-[a-z2-7]{11}")

_BASE32 = "abcdefghijklmnopqrstuvwxyz234567"


def _row(hsm, cluster_id):
    found = hsm.describe_clusters(Filters={"clusterIds": [cluster_id]})["Clusters"]
    return found[0] if found else None


def _wait_for(hsm, cluster_id, states, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        row = _row(hsm, cluster_id)
        if row is None or row["State"] in states:
            return row
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster remained {row['State']!r} beyond {budget_s}s")
        time.sleep(2)


def _delete_cluster(hsm, ec2, cluster_id, vpc_id):
    """Delete once deletable, wait until DELETED, then until its security group leaves the VPC."""
    row = _wait_for(hsm, cluster_id, {"UNINITIALIZED", "DELETED"}, 420)
    if row is not None and row["State"] != "DELETED":
        try:
            hsm.delete_cluster(ClusterId=cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "CloudHsmResourceNotFoundException":
                raise
        _wait_for(hsm, cluster_id, {"DELETED"}, 420)
    _group_gone(ec2, cluster_id, vpc_id)


def _group_gone(ec2, cluster_id, vpc_id, budget_s=180):
    """Wait until the cluster's own security group has left its VPC, so the VPC can be deleted."""
    by_name = [{"Name": "vpc-id", "Values": [vpc_id]},
               {"Name": "group-name", "Values": [f"cloudhsm-{cluster_id}-sg"]}]
    deadline = time.monotonic() + budget_s
    while ec2.describe_security_groups(Filters=by_name)["SecurityGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted cluster's security group stayed for {budget_s} s")
        time.sleep(2)


def _keys(hsm, cluster_id):
    return {t["Key"] for t in hsm.list_tags(ResourceId=cluster_id)["TagList"]}


def _keys_become(hsm, cluster_id, want, budget_s=60):
    """Poll ListTags until its keys are ``want``; a tag written through another API may trail."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _keys(hsm, cluster_id)
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"ListTags keys are {sorted(seen)!r}, expected {sorted(want)!r}")
        time.sleep(2)


def _not_found(cluster_id):
    return {
        "StatusCode": 400,
        "ErrorCode": "CloudHsmResourceNotFoundException",
        "ErrorMessage": f"The resource '{cluster_id}' was not found.",
    }


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResources and UntagResources over a live and a never-created cluster ARN change the live
    cluster and report only the unknown one in FailedResourcesMap with CloudHSM's not-found error.
    """
    hsm = ctx.client("cloudhsmv2")
    rgt = ctx.client("resourcegroupstaggingapi")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    marker = ctx.unique_name("sim2real-xsvc-fail-")

    live_id = hsm.create_cluster(
        HsmType="hsm2m.medium", Mode="FIPS", SubnetIds=[net.subnet_ids[0]],
        TagList=[{"Key": "sim2real", "Value": marker}],
    )["Cluster"]["ClusterId"]
    ctx.on_cleanup(lambda cid=live_id: _delete_cluster(hsm, ec2, cid, net.vpc_id))
    assert _CLUSTER_ID.fullmatch(live_id), "CreateCluster returned an id not of the form the unknown id takes"
    assert _wait_for(hsm, live_id, {"UNINITIALIZED"}, 420) is not None, (
        "the cluster left DescribeClusters before it reached UNINITIALIZED"
    )
    ghost_id = "cluster-" + "".join(secrets.choice(_BASE32) for _ in range(11))
    assert _row(hsm, ghost_id) is None, "the generated cluster id names an existing cluster"
    prefix = f"arn:aws:cloudhsm:{ctx.region}:{ctx.account}:cluster/"
    live_arn, ghost_arn = prefix + live_id, prefix + ghost_id

    # Positive control: the live ARN alone tags cleanly.
    alone = rgt.tag_resources(ResourceARNList=[live_arn], Tags={"sim2real-solo": "yes"})
    assert alone["FailedResourcesMap"] == {}, (
        f"TagResources of the live cluster alone failed {len(alone['FailedResourcesMap'])} entry(ies)"
    )
    _keys_become(hsm, live_id, {"sim2real", "sim2real-solo"})

    tagged = rgt.tag_resources(ResourceARNList=[live_arn, ghost_arn], Tags={"sim2real-pair": "yes"})
    failed = tagged["FailedResourcesMap"]
    assert sorted(failed) == [ghost_arn], f"expected only the unknown ARN to fail, {len(failed)} failed"
    assert failed[ghost_arn] == _not_found(ghost_id), (
        f"unexpected failure entry for the unknown cluster: {failed[ghost_arn]['ErrorCode']!r}, "
        f"status {failed[ghost_arn]['StatusCode']!r}"
    )
    _keys_become(hsm, live_id, {"sim2real", "sim2real-solo", "sim2real-pair"})
    assert _row(hsm, ghost_id) is None, "tagging the unknown ARN made a cluster appear"

    untagged = rgt.untag_resources(
        ResourceARNList=[live_arn, ghost_arn], TagKeys=["sim2real-pair", "sim2real-solo"]
    )
    failed = untagged["FailedResourcesMap"]
    assert sorted(failed) == [ghost_arn], f"expected only the unknown ARN to fail, {len(failed)} failed"
    assert failed[ghost_arn] == _not_found(ghost_id), (
        f"unexpected untag failure entry: {failed[ghost_arn]['ErrorCode']!r}, "
        f"status {failed[ghost_arn]['StatusCode']!r}"
    )
    _keys_become(hsm, live_id, {"sim2real"})


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

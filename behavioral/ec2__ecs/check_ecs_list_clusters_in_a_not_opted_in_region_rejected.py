"""ecs-list-clusters-in-a-not-opted-in-region-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecs-list-clusters-in-a-not-opted-in-region-rejected"
GROUP = "cluster-inventory-region-sweep"
SERVICES = ["ec2", "ecs"]

_CODE = "UnrecognizedClientException"
_MESSAGE = "The security token included in the request is invalid."


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) that fn() raises; an AssertionError if it returns a response."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call answered instead of being refused: {answer!r}")


def _drop_cluster(ecs, arn: str) -> None:
    try:
        ecs.delete_cluster(cluster=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ClusterNotFoundException":
            raise


def _cluster_arns(ecs) -> list:
    return [a for page in ecs.get_paginator("list_clusters").paginate()
            for a in page.get("clusterArns", [])]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListClusters sent to a Region the account has not opted in to is refused with
    UnrecognizedClientException rather than answered with an empty clusterArns list, while the
    same call in the check's own Region lists the cluster the check created there.
    """
    ec2 = ctx.client("ec2")
    reachable = {r["RegionName"] for r in ec2.describe_regions()["Regions"]}
    closed = sorted(r["RegionName"] for r in ec2.describe_regions(
        AllRegions=True,
        Filters=[{"Name": "opt-in-status", "Values": ["not-opted-in"]}])["Regions"])
    assert closed, "DescribeRegions(AllRegions=True) lists no not-opted-in Region"
    assert not set(closed) & reachable, (
        f"Regions {sorted(set(closed) & reachable)!r} are reported both not-opted-in and enabled")
    assert ctx.region in reachable, f"the check's Region {ctx.region!r} is not in {sorted(reachable)!r}"
    away = closed[0]

    # Legal neighbour first: the identical call where the account is enabled lists our cluster.
    home = ctx.client("ecs")
    name = ctx.unique_name("sim2real-ecs-optin-")
    arn = home.create_cluster(clusterName=name,
                              tags=[{"key": "sim2real", "value": name}])["cluster"]["clusterArn"]
    ctx.on_cleanup(lambda a=arn: _drop_cluster(home, a))
    assert arn == f"arn:aws:ecs:{ctx.region}:{ctx.account}:cluster/{name}", (
        f"CreateCluster returned the ARN {arn!r}")
    listed = _cluster_arns(home)
    assert arn in listed, (
        f"ListClusters in {ctx.region} does not include the created cluster; it listed {len(listed)} ARNs")

    code, message = _refusal(lambda: ctx.client("ecs", region=away).list_clusters())
    assert code == _CODE, (
        f"ListClusters in the not-opted-in Region {away!r} raised {code!r}, expected {_CODE!r}")
    assert message == _MESSAGE, f"the {_CODE} message was {message!r}, expected {_MESSAGE!r}"

    # The refusal is about the Region, not the cluster: our cluster is still listed at home.
    again = _cluster_arns(home)
    assert arn in again, f"after the refused call the home listing lost {arn!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

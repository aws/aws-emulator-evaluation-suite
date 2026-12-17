"""disassociate-gateway-from-a-never-associated-cluster-answers-inactive."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disassociate-gateway-from-a-never-associated-cluster-answers-inactive"
GROUP = "gateway"
SERVICES = ["ecs"]

_MARK = [{"key": "sim2real", "value": "gw-unassociated"}]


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


def _associated(ecs, gw_arn: str) -> dict:
    """Cluster ARN to association status for every cluster the gateway lists."""
    out, token = {}, None
    while True:
        kw = {"gateway": gw_arn}
        if token:
            kw["nextToken"] = token
        page = ecs.list_gateway_cluster_associations(**kw)
        out.update({a["clusterArn"]: a["status"] for a in page["gatewayClusterAssociations"]})
        token = page.get("nextToken")
        if not token:
            return out


def _until(ctx, read, done, what: str):
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 10.0)))
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen; last read {last!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DisassociateGatewayFromCluster naming a live cluster the gateway was never associated with
    answers INACTIVE without touching the gateway's real association; associating then
    disassociating that cluster round-trips it through ACTIVE and back out of the listing.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DisassociateGatewayFromCluster.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    net = ctx.network()

    role_name = ctx.unique_name("sim2real-gw-unassoc-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "gw-unassociated"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    reads = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": "*",
        "Action": ["elasticloadbalancing:Describe*", "ec2:DescribeSubnets", "ec2:DescribeVpcs",
                   "ec2:DescribeSecurityGroups"]}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="gateway-reads", PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="gateway-reads"), "NoSuchEntity"))

    arns = {}
    for label in ("paired", "stranger"):
        name = ctx.unique_name(f"sim2real-gw-unassoc-{label}-")
        arns[label] = ecs.create_cluster(clusterName=name, tags=_MARK)["cluster"]["clusterArn"]
        ctx.on_cleanup(_teardown(lambda n=name: ecs.delete_cluster(cluster=n), "ClusterNotFoundException"))

    gw_name = ctx.unique_name("sim2real-gw-unassoc-")
    gateway = None
    for attempt in range(10):
        try:
            gateway = ecs.create_gateway(
                name=gw_name, infrastructureRoleArn=role_arn, deletionProtection=False,
                clientToken=str(uuid.uuid4()),
                configuration={"hostSharedAlb": {"scheme": "internal",
                                                 "networkConfiguration": {"subnets": net.subnet_ids[:2]}}},
                tags=_MARK,
            )
            break
        except ClientError as exc:
            # A role created moments ago becomes assumable only once IAM has propagated it.
            if exc.response["Error"]["Code"] not in ("AccessDeniedException", "ClientException") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    gw_arn = gateway["gatewayArn"]

    def _drop_gateway() -> None:
        ecs.delete_gateway(gateway=gw_arn)
        _until(ctx, lambda: ecs.list_gateways(names=[gw_name])["gateways"], lambda g: not g,
               "the deleted gateway leaving ListGateways")

    ctx.on_cleanup(_teardown(_drop_gateway, "GatewayNotFoundException"))

    for label in ("paired", "stranger"):
        ctx.on_cleanup(_teardown(
            lambda c=arns[label]: ecs.disassociate_gateway_from_cluster(gateway=gw_arn, cluster=c),
            "ResourceNotFoundException", "ClusterNotFoundException", "GatewayNotFoundException"))

    paired = ecs.associate_gateway_with_cluster(gateway=gw_arn, cluster=arns["paired"])
    assert paired["status"] == "ACTIVE", f"associating the first cluster answered {paired['status']!r}"
    _until(ctx, lambda: _associated(ecs, gw_arn), lambda a: a.get(arns["paired"]) == "ACTIVE",
           "the paired cluster's association listing ACTIVE")

    stray = ecs.disassociate_gateway_from_cluster(gateway=gw_arn, cluster=arns["stranger"])
    assert (stray["status"], stray["clusterArn"], stray["gatewayArn"]) == (
        "INACTIVE", arns["stranger"], gw_arn), (
        f"disassociating a never-associated cluster answered status {stray['status']!r}"
    )
    after = _associated(ecs, gw_arn)
    assert after == {arns["paired"]: "ACTIVE"}, (
        f"after the stray disassociation the gateway lists {len(after)} association(s) with statuses "
        f"{sorted(after.values())!r}, expected only the paired cluster ACTIVE"
    )

    joined = ecs.associate_gateway_with_cluster(gateway=gw_arn, cluster=arns["stranger"])
    assert joined["status"] == "ACTIVE", f"associating the second cluster answered {joined['status']!r}"
    left = ecs.disassociate_gateway_from_cluster(gateway=gw_arn, cluster=arns["stranger"])
    assert (left["status"], left["clusterArn"]) == ("INACTIVE", arns["stranger"]), (
        f"disassociating the now-associated cluster answered {left['status']!r}"
    )
    _until(ctx, lambda: _associated(ecs, gw_arn), lambda a: arns["stranger"] not in a,
           "the second cluster leaving the gateway's associations")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""delete-gateway-with-an-active-cluster-association-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-gateway-with-an-active-cluster-association-rejected"
GROUP = "gateway"
SERVICES = ["ecs"]

_MARK = [{"key": "sim2real", "value": "gw-delete-held"}]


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


_EXPECTED = (
    "ClientException",
    "Cannot delete gateway with active cluster associations. Disassociate all clusters first.",
)


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {result!r}")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteGateway on a gateway still associated with a cluster is refused and the gateway stays
    ACTIVE and associated; after DisassociateGatewayFromCluster the same delete succeeds.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DeleteGateway.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    net = ctx.network()

    role_name = ctx.unique_name("sim2real-gw-held-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "gw-delete-held"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    reads = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": "*",
        "Action": ["elasticloadbalancing:Describe*", "ec2:DescribeSubnets", "ec2:DescribeVpcs",
                   "ec2:DescribeSecurityGroups"]}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="gateway-reads", PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="gateway-reads"), "NoSuchEntity"))

    cluster = ctx.unique_name("sim2real-gw-held-")
    cluster_arn = ecs.create_cluster(clusterName=cluster, tags=_MARK)["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    gw_name = ctx.unique_name("sim2real-gw-held-")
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

    held = ecs.associate_gateway_with_cluster(gateway=gw_arn, cluster=cluster)
    ctx.on_cleanup(_teardown(
        lambda: ecs.disassociate_gateway_from_cluster(gateway=gw_arn, cluster=cluster),
        "ResourceNotFoundException", "ClusterNotFoundException", "GatewayNotFoundException"))
    assert held["status"] == "ACTIVE", f"associating the cluster answered {held['status']!r}"
    _until(ctx, lambda: _associated(ecs, gw_arn), lambda a: a.get(cluster_arn) == "ACTIVE",
           "the association listing ACTIVE")

    got = _refusal(lambda: ecs.delete_gateway(gateway=gw_arn))
    assert got == _EXPECTED, f"deleting an associated gateway gave {got!r}, expected {_EXPECTED!r}"
    still = ecs.list_gateways(names=[gw_name])["gateways"]
    assert [(g["gatewayArn"], g["status"]) for g in still] == [(gw_arn, "ACTIVE")], (
        f"after the refused delete ListGateways shows {[g['status'] for g in still]!r}"
    )
    assert _associated(ecs, gw_arn) == {cluster_arn: "ACTIVE"}, "the refused delete changed the association"

    freed = ecs.disassociate_gateway_from_cluster(gateway=gw_arn, cluster=cluster)
    assert freed["status"] == "INACTIVE", f"disassociating answered {freed['status']!r}"
    _until(ctx, lambda: _associated(ecs, gw_arn), lambda a: cluster_arn not in a,
           "the cluster leaving the gateway's associations")
    deleted = ecs.delete_gateway(gateway=gw_arn)
    assert deleted["gatewayArn"] == gw_arn, "DeleteGateway answered for another gateway"
    _until(ctx, lambda: ecs.list_gateways(names=[gw_name])["gateways"], lambda g: not g,
           "the deleted gateway leaving ListGateways")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

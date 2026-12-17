"""auto-mode-node-role-that-does-not-exist-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "auto-mode-node-role-that-does-not-exist-rejected"
GROUP = "auto-mode-lifecycle"
SERVICES = ["ec2", "eks"]


def _budget(ctx, seconds: float, margin: float) -> float:
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - margin))


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _new_role(ctx, iam, service: str, policy: str) -> tuple[str, str]:
    role = ctx.unique_name("sim2real-amr-")[:60]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": ["sts:AssumeRole", "sts:TagSession"]}
        ],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r))
    iam.attach_role_policy(RoleName=role, PolicyArn=f"arn:aws:iam::aws:policy/{policy}")
    return role, arn


def _drop_role(iam, role: str) -> None:
    try:
        for attached in iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=role, PolicyArn=attached["PolicyArn"])
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


_PRESENT = "<cluster present>"


def _describe_refusal(eks, name: str) -> str:
    """The ResourceNotFoundException message for ``name``, or a marker while the cluster exists."""
    try:
        eks.describe_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return exc.response["Error"].get("Message", "")
        raise
    return _PRESENT


def _remove_cluster(ctx, eks, name: str) -> None:
    try:
        eks.delete_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    budget = _budget(ctx, 1200, 5)
    deadline = time.monotonic() + budget
    pause = 2.0
    while _describe_refusal(eks, name) == _PRESENT:
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {name} still present {budget:.0f}s after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _request(name: str, cluster_role: str, node_role: str, subnets: list[str]) -> dict:
    return dict(
        name=name,
        roleArn=cluster_role,
        resourcesVpcConfig={"subnetIds": subnets},
        accessConfig={"authenticationMode": "API"},
        computeConfig={"enabled": True, "nodePools": ["general-purpose"], "nodeRoleArn": node_role},
        kubernetesNetworkConfig={"elasticLoadBalancing": {"enabled": True}},
        storageConfig={"blockStorage": {"enabled": True}},
        bootstrapSelfManagedAddons=False,
        tags={"sim2real": CHECK},
    )


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "depends:aws-managed-policy:AmazonEKSWorkerNodePolicy",
    "plane:control",
)
def run(ctx) -> None:
    """An Auto Mode create naming a node role that IAM no longer holds is refused and leaves no
    cluster; the identical create with a live node role is accepted.
    """
    eks = ctx.client("eks")
    iam = ctx.client("iam")
    subnets = ctx.network().subnet_ids[:2]
    assert len(subnets) == 2, f"an EKS cluster needs subnets in two zones; got {subnets!r}"

    _, cluster_role = _new_role(ctx, iam, "eks.amazonaws.com", "AmazonEKSClusterPolicy")
    _, live_node_role = _new_role(ctx, iam, "ec2.amazonaws.com", "AmazonEKSWorkerNodePolicy")
    dead_name, dead_node_role = _new_role(ctx, iam, "ec2.amazonaws.com", "AmazonEKSWorkerNodePolicy")
    _drop_role(iam, dead_name)
    code, _ = _refusal(lambda: iam.get_role(RoleName=dead_name))
    assert code == "NoSuchEntity", f"the deleted node role still reads back: {code!r}"

    # Positive control first: the create with a live node role is accepted. Its retry also
    # absorbs IAM propagation of the roles created just above.
    accepted = ctx.unique_name("sim2real-amr-")[:100]
    created = None
    for attempt in range(8):
        try:
            created = eks.create_cluster(**_request(accepted, cluster_role, live_node_role, subnets))["cluster"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(lambda: _remove_cluster(ctx, eks, accepted))
    assert created["status"] == "CREATING", f"the control create should start CREATING; got {created['status']!r}"
    assert created["computeConfig"]["nodeRoleArn"] == live_node_role, (
        f"the control's node role reads back as {created['computeConfig'].get('nodeRoleArn')!r}"
    )

    # The one broken thing: the same request naming the node role IAM no longer holds.
    refused = ctx.unique_name("sim2real-amr-")[:100]
    code, message = _refusal(lambda: eks.create_cluster(**_request(refused, cluster_role, dead_node_role, subnets)))
    assert (code, message) == ("InvalidParameterException", "Provided NodeRole does not exist"), (
        f"a node role that does not exist answered {(code, message)!r}"
    )
    absent = _describe_refusal(eks, refused)
    assert absent == f"No cluster found for name: {refused}.", f"the refused create left a cluster: {absent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

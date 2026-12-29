"""virtual-cluster-second-on-same-namespace-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "virtual-cluster-second-on-same-namespace-rejected"
GROUP = "namespace-mapping"
SERVICES = ["eks", "emr-containers", "iam"]

EKS_ACTIVE_S = 1200
EKS_GONE_S = 900
REGISTER_S = 480
VC_TERMINATED_S = 300
PRIMARY_NS = "default"
SIBLING_NS = "kube-public"
ID_PATTERN = r"[0-9a-z]{1,64}"


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "plane:control",
)
def run(ctx) -> None:
    """A namespace holds one running virtual cluster: a second one on it is refused, a sibling
    namespace on the same EKS cluster is accepted, and the namespace is free again once terminated.

    Reference: https://docs.aws.amazon.com/emr/latest/EMR-on-EKS-DevelopmentGuide/emr-eks-concepts.html
    """
    emrc = ctx.client("emr-containers")
    cluster = _node_less_cluster(ctx)

    first = _register(ctx, emrc, cluster, PRIMARY_NS)
    ctx.on_cleanup(lambda vc=first: _terminate(emrc, vc))
    _assert_mapping(emrc, first, cluster, PRIMARY_NS)

    second_name = ctx.unique_name("sim2real-vc-dup-")
    try:
        made = emrc.create_virtual_cluster(**_vc_request(ctx, second_name, cluster, PRIMARY_NS))
    except ClientError as err:
        refused = (err.response["Error"]["Code"], err.response["Error"].get("Message"))
    else:
        ctx.on_cleanup(lambda vc=made["id"]: _terminate(emrc, vc))
        raise AssertionError(f"a second virtual cluster on {PRIMARY_NS!r} was accepted: {made!r}")
    expected = (
        "ValidationException",
        f"Unable to create VirtualCluster for clusterId={cluster} and namespace={PRIMARY_NS}. "
        "A virtual cluster already exists for this cluster and namespace.",
    )
    assert refused == expected, (
        f"second virtual cluster on {PRIMARY_NS!r} refused with {refused!r}"
    )

    sibling = _register(ctx, emrc, cluster, SIBLING_NS)
    ctx.on_cleanup(lambda vc=sibling: _terminate(emrc, vc))
    _assert_mapping(emrc, sibling, cluster, SIBLING_NS)
    assert sibling != first, f"both namespaces were given the id {first!r}"

    running = _running_settled(emrc, cluster, {first, sibling})
    assert second_name not in running.values(), (
        f"the refused virtual cluster is listed as running: {sorted(running.values())!r}"
    )
    assert set(running) == {first, sibling}, (
        f"running virtual clusters on the EKS cluster are {sorted(running)!r}, expected the two "
        "registered ones"
    )

    _terminate(emrc, first)
    again = _register(ctx, emrc, cluster, PRIMARY_NS)
    ctx.on_cleanup(lambda vc=again: _terminate(emrc, vc))
    _assert_mapping(emrc, again, cluster, PRIMARY_NS)
    assert again not in (first, sibling), (
        f"re-registering the freed namespace returned {again!r}, already held by {first!r} or {sibling!r}"
    )
    running = _running_settled(emrc, cluster, {again, sibling})
    assert set(running) == {again, sibling}, (
        f"after re-registering {PRIMARY_NS!r} the running set is {sorted(running)!r}"
    )


def _vc_request(ctx, name: str, cluster: str, namespace: str) -> dict:
    return {
        "name": name,
        "clientToken": ctx.unique_name("tok-"),
        "containerProvider": {
            "type": "EKS",
            "id": cluster,
            "info": {"eksInfo": {"namespace": namespace}},
        },
        "tags": {"sim2real": CHECK},
    }


def _register(ctx, emrc, cluster: str, namespace: str) -> str:
    """CreateVirtualCluster, retried only while EMR is still gaining access to a new EKS cluster."""
    request = _vc_request(ctx, ctx.unique_name("sim2real-vc-"), cluster, namespace)
    not_ready = (
        "is not reachable as its connection is currently being updated",
        f"Required resource {namespace} not found on the cluster.",
    )
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(REGISTER_S, left - 600))
    pause = 2.0
    while True:
        try:
            vc_id = emrc.create_virtual_cluster(**request)["id"]
            break
        except ClientError as err:
            message = err.response["Error"].get("Message", "")
            if not any(m in message for m in not_ready) or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    assert isinstance(vc_id, str) and re.fullmatch(ID_PATTERN, vc_id), (
        f"CreateVirtualCluster returned id {vc_id!r}"
    )
    return vc_id


def _assert_mapping(emrc, vc_id: str, cluster: str, namespace: str) -> None:
    vc = emrc.describe_virtual_cluster(id=vc_id)["virtualCluster"]
    provider = vc["containerProvider"]
    got = (vc["state"], provider["type"], provider["id"], provider["info"]["eksInfo"]["namespace"])
    assert got == ("RUNNING", "EKS", cluster, namespace), (
        f"virtual cluster reads {got!r}, expected RUNNING on {cluster}/{namespace}"
    )


def _running_names(emrc, cluster: str) -> dict:
    """Running virtual clusters on this EKS cluster, id to name, across every page."""
    found = {}
    pages = emrc.get_paginator("list_virtual_clusters").paginate(
        containerProviderId=cluster, containerProviderType="EKS", states=["RUNNING"]
    )
    for page in pages:
        for vc in page["virtualClusters"]:
            found[vc["id"]] = vc["name"]
    return found


def _running_settled(emrc, cluster: str, want: set) -> dict:
    """The running listing, re-read for a bounded time until it shows exactly ``want``."""
    deadline = time.monotonic() + 120
    pause = 2.0
    while True:
        running = _running_names(emrc, cluster)
        if set(running) == want or time.monotonic() > deadline:
            return running
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _terminate(emrc, vc_id: str) -> None:
    """Delete a virtual cluster and wait until it reads TERMINATED."""
    state = emrc.describe_virtual_cluster(id=vc_id)["virtualCluster"]["state"]
    if state == "TERMINATED":
        return
    if state != "TERMINATING":
        emrc.delete_virtual_cluster(id=vc_id)
    deadline = time.monotonic() + VC_TERMINATED_S
    pause = 2.0
    while True:
        state = emrc.describe_virtual_cluster(id=vc_id)["virtualCluster"]["state"]
        if state == "TERMINATED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"virtual cluster still {state!r} after {VC_TERMINATED_S}s")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _node_less_cluster(ctx) -> str:
    """An EKS cluster with no nodes in the run's network; its built-in namespaces exist at once."""
    iam = ctx.client("iam")
    eks = ctx.client("eks")
    net = ctx.network()
    subnets = [net.subnets[az] for az in net.availability_zones][:3]
    assert len(subnets) >= 2, f"the network spans fewer than two zones: {net.availability_zones!r}"

    role_name = ctx.unique_name("sim2real-vcns-eks-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "eks.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    policy = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=policy)
    ctx.on_cleanup(
        _gone_ok(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=policy), "NoSuchEntity")
    )

    name = ctx.unique_name("sim2real-vcns-")
    for attempt in range(10):
        try:
            eks.create_cluster(
                name=name,
                roleArn=role_arn,
                resourcesVpcConfig={
                    "subnetIds": subnets,
                    "endpointPublicAccess": True,
                    "endpointPrivateAccess": False,
                },
                accessConfig={"authenticationMode": "API_AND_CONFIG_MAP"},
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as err:
            # A role created moments ago is not yet assumable by EKS.
            if err.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 15))
    ctx.on_cleanup(lambda: _delete_cluster(eks, name))

    deadline = time.monotonic() + EKS_ACTIVE_S
    pause = 2.0
    while True:
        status = eks.describe_cluster(name=name)["cluster"]["status"]
        if status == "ACTIVE":
            return name
        assert status == "CREATING", f"EKS cluster went {status!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"EKS cluster still {status!r} after {EKS_ACTIVE_S}s")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _delete_cluster(eks, name: str) -> None:
    try:
        eks.delete_cluster(name=name)
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + EKS_GONE_S
    pause = 2.0
    while True:
        try:
            eks.describe_cluster(name=name)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"EKS cluster not deleted within {EKS_GONE_S}s")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _gone_ok(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

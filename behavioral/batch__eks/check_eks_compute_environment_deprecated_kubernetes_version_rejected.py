"""eks-compute-environment-deprecated-kubernetes-version-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eks-compute-environment-deprecated-kubernetes-version-rejected"
GROUP = "eks-validation"
SERVICES = ["batch", "eks"]

_DEPRECATED = "1.23"
_BATCH_PREFIX = "Error executing request, Exception : "
_REQUEST_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _refusal(fn):
    """(code, message) of the refusal; a request that is accepted raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected CreateComputeEnvironment to be refused, it returned {result!r}")


def _request(ctx, name, cluster_arn, version, group_id):
    """A minimal EKS compute environment; version None leaves Batch to pick its latest supported one."""
    image = {"imageType": "EKS_AL2023"}
    if version is not None:
        image["imageKubernetesVersion"] = version
    return {
        "computeEnvironmentName": name,
        "type": "MANAGED",
        "state": "ENABLED",
        "eksConfiguration": {"eksClusterArn": cluster_arn, "kubernetesNamespace": "sim2real-jobs"},
        "computeResources": {
            "type": "EC2",
            "allocationStrategy": "BEST_FIT_PROGRESSIVE",
            "minvCpus": 0,
            "maxvCpus": 2,
            "instanceTypes": ["m5.large"],
            "subnets": ctx.network().subnet_ids[:1],
            "securityGroupIds": [group_id],
            "instanceRole": f"{cluster_arn.split(':eks:')[0]}:iam::{ctx.account}:instance-profile/{name}",
            "ec2Configuration": [image],
        },
        "tags": {"sim2real": CHECK},
    }


def _create_or_clean(ctx, batch, request):
    """Send the create; a compute environment it makes is deleted at the end."""

    def call():
        out = batch.create_compute_environment(**request)
        name = request["computeEnvironmentName"]
        ctx.on_cleanup(lambda n=name: batch.delete_compute_environment(computeEnvironment=n))
        return out

    return call


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An EKS compute environment naming a long-retired Kubernetes version is refused as deprecated
    before Batch asks EKS for the cluster, while the same request naming no version reaches that lookup.
    """
    batch = ctx.client("batch")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    absent = ctx.unique_name("sim2real-xsvc-absent-")
    cluster_arn = f"arn:{partition}:eks:{ctx.region}:{ctx.account}:cluster/{absent}"
    group_id = ctx.network().security_group_id

    good_name = ctx.unique_name("sim2real-xsvc-dep-ok-")
    code, msg = _refusal(_create_or_clean(ctx, batch, _request(ctx, good_name, cluster_arn, None, group_id)))
    head = f"No cluster found for name: {absent}. (Service: Eks, Status Code: 404, Request ID: "
    tail = ") (SDK Attempt Count: 1)"
    assert code == "ClientException", f"no version named: expected ClientException, got {code!r}: {msg!r}"
    assert msg.startswith(head) and msg.endswith(tail), (
        "with no version named, Batch picks one it supports and should reach the EKS cluster "
        f"lookup; message was {msg!r}"
    )
    assert _REQUEST_ID.fullmatch(msg[len(head):-len(tail)]), f"EKS request id malformed in {msg!r}"

    bad_name = ctx.unique_name("sim2real-xsvc-dep-bad-")
    code, msg = _refusal(_create_or_clean(ctx, batch, _request(ctx, bad_name, cluster_arn, _DEPRECATED, group_id)))
    expected = _BATCH_PREFIX + (
        "At least one imageKubernetesVersion specified in EC2Configuration is deprecated. Please "
        "upgrade to a supported Kubernetes version by referring to the documentation "
        "https://docs.aws.amazon.com/eks/latest/userguide/kubernetes-versions.html, RequestId: "
    )
    got = (code, msg[: len(expected)])
    assert got == ("ClientException", expected), f"deprecated version {_DEPRECATED!r}: got {(code, msg)!r}"
    assert _REQUEST_ID.fullmatch(msg[len(expected):]), f"request id malformed in {msg!r}"

    listed = batch.describe_compute_environments(computeEnvironments=[bad_name, good_name])
    assert listed["computeEnvironments"] == [], (
        f"refused creates must leave no compute environment, found {listed['computeEnvironments']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

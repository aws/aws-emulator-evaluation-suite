"""eks-compute-environment-unsupported-kubernetes-version-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eks-compute-environment-unsupported-kubernetes-version-rejected"
GROUP = "eks-compute-environment"
SERVICES = ["batch"]

def _refusal(fn):
    """(code, message, request id) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"]["Message"],
            exc.response["ResponseMetadata"]["RequestId"],
        )
    raise AssertionError(f"the compute environment was accepted, expected a refusal: {result!r}")


def _environments(batch, names: list) -> list:
    """Names among ``names`` that DescribeComputeEnvironments still reports in a live status."""
    found = batch.describe_compute_environments(computeEnvironments=names)["computeEnvironments"]
    return sorted(c["computeEnvironmentName"] for c in found if c["status"] != "DELETED")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateComputeEnvironment refuses an EKS environment whose imageKubernetesVersion Batch does not
    support before it looks the cluster up; the same request without imageKubernetesVersion gets past
    that check and is refused only for the missing cluster. No environment is created either way.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/supported_kubernetes_version.html
    """
    batch = ctx.client("batch")
    cluster = ctx.unique_name("sim2real-eks-absent-")
    cluster_arn = f"arn:aws:eks:{ctx.region}:{ctx.account}:cluster/{cluster}"
    created = []

    def attempt(version):
        name = ctx.unique_name("sim2real-batch-eksce-")
        created.append(name)

        image = {"imageType": "EKS_AL2023"}
        if version is not None:
            image["imageKubernetesVersion"] = version

        def create():
            out = batch.create_compute_environment(
                computeEnvironmentName=name,
                type="MANAGED",
                computeResources={
                    "type": "EC2",
                    "allocationStrategy": "BEST_FIT_PROGRESSIVE",
                    "minvCpus": 0,
                    "maxvCpus": 2,
                    "instanceTypes": ["c5.large"],
                    "subnets": ["subnet-0123456789abcdef0"],
                    "securityGroupIds": ["sg-0123456789abcdef0"],
                    "instanceRole": f"arn:aws:iam::{ctx.account}:instance-profile/{name}",
                    "ec2Configuration": [image],
                },
                eksConfiguration={"eksClusterArn": cluster_arn, "kubernetesNamespace": "batch-jobs"},
                tags={"sim2real": CHECK},
            )
            ctx.on_cleanup(lambda: batch.delete_compute_environment(computeEnvironment=name))
            return out

        return _refusal(create)

    for version in ("1.10", "9.99"):
        code, message, request_id = attempt(version)
        assert (code, message) == (
            "ClientException",
            "Error executing request, Exception : At least one imageKubernetesVersion in "
            f"EC2Configuration is not supported., RequestId: {request_id}",
        ), f"imageKubernetesVersion {version!r} was refused with {(code, message)!r}"

    code, message, _ = attempt(None)
    assert code == "ClientException", f"the request without a version was refused with code {code!r}"
    assert "imageKubernetesVersion" not in message, (
        f"the request without imageKubernetesVersion was refused for a version: {message!r}"
    )
    assert message.startswith(f"No cluster found for name: {cluster}."), (
        f"the request without a version was refused for something other than the cluster: {message!r}"
    )

    assert _environments(batch, created) == [], (
        f"refused requests left compute environments behind: {_environments(batch, created)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""connected-cluster-gate-covers-list-reads-and-a-missing-cluster-fails-differently."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connected-cluster-gate-covers-list-reads-and-a-missing-cluster-fails-differently"
GROUP = "connected-clusters"
SERVICES = ["eks", "iam"]

_VIEW_POLICY_ARN = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"
_NOT_SUPPORTED_FOR_CONNECTED_A = (
    "InvalidRequestException",
    "This operation is not supported for connected clusters",
)
_NOT_SUPPORTED_FOR_CONNECTED_B = (
    "ClientException",
    "This operation is not supported for connected clusters",
)
# RegisterCluster's refusal while a just-created connector role is not yet visible to EKS.
_ROLE_NOT_VISIBLE_PREFIX = "Nonexistent role or missing ssm service principal in trust policy"
_GHOST_CLUSTER = ("ResourceNotFoundException", "The requested resource does not exist.")


def _teardown(undo, *not_found: str):
    """A cleanup running undo(); the resource's own not_found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def expect_error(fn, code, message):
    got_code, got_message = _error(fn)
    assert got_code == code, f"expected {code}, got {got_code}: {got_message!r}"
    assert got_message == message, f"expected message {message!r}, got {got_message!r}"


def _register_connected(ctx, eks, iam, cluster_name, role_name):
    """Create an IAM role EKS Connector/SSM may assume, register it as a connected cluster.

    Returns the role's ARN. RegisterCluster exposes no condition to poll for the role, or the
    account's EKS-connector service-linked role (minted lazily on first use), becoming visible.
    """
    trust = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": ["eks-connector.amazonaws.com", "ssm.amazonaws.com"]},
                    "Action": "sts:AssumeRole",
                }
            ],
        }
    )
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=trust)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    deadline = time.monotonic() + 180.0
    while True:
        try:
            eks.register_cluster(
                name=cluster_name,
                connectorConfig={"roleArn": role_arn, "provider": "EKS_ANYWHERE"},
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            message = exc.response["Error"].get("Message") or ""
            role_not_visible_yet = code == "InvalidRequestException" and message.startswith(
                _ROLE_NOT_VISIBLE_PREFIX
            )
            if code != "ResourcePropagationDelayException" and not role_not_visible_yet:
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"RegisterCluster still refused with {code} after 180s")
            time.sleep(5.0)
    ctx.on_cleanup(lambda: _deregister_and_wait(eks, cluster_name))
    return role_arn


def _deregister_and_wait(eks, cluster_name, timeout_s=300.0):
    """Deregister the cluster and poll DescribeCluster to not-found, so the connector role it
    names is deleted only once the registration is gone."""
    _teardown(lambda: eks.deregister_cluster(name=cluster_name), "ResourceNotFoundException")()
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        try:
            status = eks.describe_cluster(name=cluster_name)["cluster"].get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(5.0)
    raise AssertionError(
        f"connected cluster {cluster_name} still present (status {status!r}) {timeout_s:.0f}s "
        f"after DeregisterCluster"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A connected cluster refuses pod-identity (InvalidRequestException) and access-policy
    (ClientException) writes and List reads, keeping its connector role, while the same
    AssociateAccessPolicy on an unregistered cluster is ResourceNotFoundException."""
    eks = ctx.client("eks")
    iam = ctx.client("iam")

    cluster_name = ctx.unique_name("sim2real-behav-connected-")
    role_name = ctx.unique_name("sim2real-behav-connector-")
    role_arn = _register_connected(ctx, eks, iam, cluster_name, role_name)
    service_account = ctx.unique_name("sim2real-behav-sa-")

    expect_error(
        lambda: eks.create_pod_identity_association(
            clusterName=cluster_name,
            namespace="default",
            serviceAccount=service_account,
            roleArn=role_arn,
        ),
        *_NOT_SUPPORTED_FOR_CONNECTED_A,
    )
    expect_error(
        lambda: eks.list_pod_identity_associations(clusterName=cluster_name),
        *_NOT_SUPPORTED_FOR_CONNECTED_A,
    )
    expect_error(
        lambda: eks.associate_access_policy(
            clusterName=cluster_name,
            principalArn=role_arn,
            policyArn=_VIEW_POLICY_ARN,
            accessScope={"type": "cluster"},
        ),
        *_NOT_SUPPORTED_FOR_CONNECTED_B,
    )
    expect_error(
        lambda: eks.list_associated_access_policies(clusterName=cluster_name, principalArn=role_arn),
        *_NOT_SUPPORTED_FOR_CONNECTED_B,
    )

    # Effect-absent control: none of the four refusals above touched the registration.
    after = eks.describe_cluster(name=cluster_name)["cluster"]
    assert after["connectorConfig"]["roleArn"] == role_arn, (
        f"connector role is {after['connectorConfig'].get('roleArn')!r} after four refused calls, "
        f"expected it to stay {role_arn!r}"
    )

    ghost_cluster = ctx.unique_name("sim2real-behav-ghost-")
    expect_error(
        lambda: eks.associate_access_policy(
            clusterName=ghost_cluster,
            principalArn=role_arn,
            policyArn=_VIEW_POLICY_ARN,
            accessScope={"type": "cluster"},
        ),
        *_GHOST_CLUSTER,
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

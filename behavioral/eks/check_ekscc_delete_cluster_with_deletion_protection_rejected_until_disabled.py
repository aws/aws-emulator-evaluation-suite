"""ekscc-delete-cluster-with-deletion-protection-rejected-until-disabled."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ekscc-delete-cluster-with-deletion-protection-rejected-until-disabled"
GROUP = "deletion-protection"
SERVICES = ["eks"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteCluster on an ACTIVE cluster is rejected with InvalidRequestException whenever
    deletionProtection is enabled, including after UpdateClusterConfig re-enables it on a cluster
    that had been disabled: the flag re-arms the refusal instead of being latched from create time.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/deletion-protection.html
    """
    eks = ctx.client("eks")
    name = ctx.unique_name("sim2real-ekscc-dp-")
    created = _cluster(ctx, eks, name, _role(ctx), _subnets(ctx), deletionProtection=True)
    assert created.get("deletionProtection") is True, (
        f"CreateCluster with deletionProtection=True echoed {created.get('deletionProtection')!r}"
    )
    active = _poll(lambda: eks.describe_cluster(name=name)["cluster"],
                   lambda c: c["status"] in ("ACTIVE", "FAILED"), timeout_s=_ACTIVE_DEADLINE_S,
                   interval_s=15, description=f"cluster {name} terminal after create")
    assert active["status"] == "ACTIVE", f"cluster {name} ended {active['status']!r}"
    assert active.get("deletionProtection") is True, (
        f"the ACTIVE cluster reports deletionProtection {active.get('deletionProtection')!r}"
    )

    _assert_delete_rejected(eks, name)

    _toggle_protection(eks, name, False)
    assert eks.describe_cluster(name=name)["cluster"].get("deletionProtection") is False, (
        "the cluster still reports deletion protection after disabling it succeeded"
    )

    # the flag is re-armed on re-enable, not latched from create time
    _toggle_protection(eks, name, True)
    assert eks.describe_cluster(name=name)["cluster"].get("deletionProtection") is True, (
        "the cluster does not report deletion protection after re-enabling it succeeded"
    )
    _assert_delete_rejected(eks, name)

    _toggle_protection(eks, name, False)
    assert eks.describe_cluster(name=name)["cluster"].get("deletionProtection") is False, (
        "the cluster still reports deletion protection after disabling it a second time"
    )

    eks.delete_cluster(name=name)
    _poll(lambda: _absent_code(lambda: eks.describe_cluster(name=name)),
          lambda code: code == "ResourceNotFoundException", timeout_s=_GONE_DEADLINE_S,
          interval_s=15, description=f"cluster {name} gone after the unprotected delete")


def _assert_delete_rejected(eks, name: str) -> None:
    """DeleteCluster on the protected, ACTIVE cluster is refused and leaves it untouched."""
    got = _error(lambda: eks.delete_cluster(name=name))
    assert got == ("InvalidRequestException",
                   f"Cluster {name} cannot be deleted while DeletionProtection is enabled."), (
        f"DeleteCluster on a protected ACTIVE cluster returned {got!r}"
    )
    after = eks.describe_cluster(name=name)["cluster"]
    assert (after["status"], after.get("deletionProtection")) == ("ACTIVE", True), (
        f"the refused delete changed the cluster: status {after['status']!r}, "
        f"deletionProtection {after.get('deletionProtection')!r}"
    )


def _toggle_protection(eks, name: str, value: bool) -> None:
    """UpdateClusterConfig sets deletionProtection to value and runs to Successful."""
    update = eks.update_cluster_config(name=name, deletionProtection=value)["update"]
    assert update["type"] == "DeletionProtectionUpdate", f"the update is typed {update['type']!r}"
    done = _poll(lambda: eks.describe_update(name=name, updateId=update["id"])["update"],
                 lambda u: u["status"] in ("Successful", "Failed", "Cancelled"), timeout_s=600,
                 interval_s=10, description=f"deletion-protection {value} update on {name} terminal")
    assert done["status"] == "Successful", (
        f"setting deletion protection to {value} on {name} ended {done['status']!r}"
    )


_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_K8S_VERSION = "1.33"
#: A control plane takes 7-15 minutes to reach ACTIVE and several to delete.
_ACTIVE_DEADLINE_S = 1500
_GONE_DEADLINE_S = 1200


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal fn() raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS refuses it")


def _absent_code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" when it succeeds; for asserting an absence."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _role(ctx) -> str:
    """A cluster service role of our own, trusted by EKS and holding the cluster policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ekscc-role-")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
        "Action": "sts:AssumeRole"}]})
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY), "NoSuchEntity"))
    return arn


def _subnets(ctx) -> list[str]:
    """Two subnets of the run's shared network, in distinct AZs that host EKS control planes."""
    by_az = ctx.network().subnets
    ec2 = ctx.client("ec2")
    zone_ids = {
        z["ZoneName"]: z["ZoneId"]
        for z in ec2.describe_availability_zones(ZoneNames=list(by_az))["AvailabilityZones"]
    }
    subnets = [by_az[az] for az in sorted(by_az) if zone_ids[az] not in _NO_EKS_AZS]
    assert len(subnets) >= 2, f"the shared network has {len(subnets)} EKS-capable AZs; EKS needs two"
    return subnets[:2]


#: Zone IDs EKS documents as lacking control-plane capacity (UnsupportedAvailabilityZone).
_NO_EKS_AZS = {"use1-az3", "usw1-az2", "usw2-az4", "cac1-az3", "cac1-az4"}


def _cluster(ctx, eks, name: str, role_arn: str, subnets: list[str], **extra) -> dict:
    """create_cluster with its teardown registered first; retries only the new role's propagation."""
    ctx.on_cleanup(lambda: _drop_cluster(eks, name))
    deadline = time.monotonic() + 120
    while True:
        try:
            return eks.create_cluster(
                name=name, version=_K8S_VERSION, roleArn=role_arn,
                resourcesVpcConfig={"subnetIds": subnets}, tags={"sim2real": CHECK},
                **extra)["cluster"]
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if (exc.response["Error"]["Code"] != "InvalidParameterException"
                    or "role" not in msg.lower() or time.monotonic() > deadline):
                raise
            time.sleep(5)


def _drop_cluster(eks, name: str) -> None:
    """Disable deletion protection if an ACTIVE cluster still has it, delete, and wait until gone.

    A failed delete raises. A CREATING cluster deletes despite the protection."""
    deadline = time.monotonic() + _ACTIVE_DEADLINE_S + _GONE_DEADLINE_S
    while True:
        try:
            cluster = eks.describe_cluster(name=name)["cluster"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if cluster["status"] == "ACTIVE" and cluster.get("deletionProtection"):
            try:
                eks.update_cluster_config(name=name, deletionProtection=False)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceInUseException":
                    raise
        elif cluster["status"] != "DELETING":
            try:
                eks.delete_cluster(name=name)
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code not in ("ResourceInUseException", "InvalidRequestException"):
                    raise
        if time.monotonic() > deadline:
            raise RuntimeError(f"eks cluster {name} still describes as {cluster['status']!r}")
        time.sleep(15)


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

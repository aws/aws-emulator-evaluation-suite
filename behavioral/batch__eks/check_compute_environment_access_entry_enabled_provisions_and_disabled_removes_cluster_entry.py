"""compute-environment-access-entry-enabled-provisions-and-disabled-removes-cluster-entry."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "compute-environment-access-entry-enabled-provisions-and-disabled-removes-cluster-entry"
GROUP = "eks-access-entry"
SERVICES = ["batch", "eks"]

_TAG = {"sim2real": CHECK}
_BATCH_ROLE = "role/aws-service-role/batch.amazonaws.com/AWSServiceRoleForBatch"
_CLUSTER_POLICY = "cluster-access-policy/AWSBatchClusterPolicy"


def _deadline(ctx, want_s: float) -> float:
    left = ctx.time_left()
    cap = want_s if left is None else max(5.0, min(want_s, left - 120.0))
    return time.monotonic() + cap


def _until(read, done, what: str, deadline: float):
    """Read until ``done(value)`` holds, backing off from 2 s; raise naming the last value."""
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {got!r}")


def _retry_dependency(fn, attempts: int = 10) -> None:
    delay = 2.0
    for n in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or n == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _network(ctx, ec2):
    """A tagged VPC with subnets in two zones and one security group, deleted in order."""
    spec = lambda kind: [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]
    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc)),
                             "InvalidVpcID.NotFound"))
    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the cluster needs two zones; the region offers {zones!r}"
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.71.{i}.0/24", AvailabilityZone=zone,
                                TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(
            lambda s=sid: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=s)),
            "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg-"), Description="sim2real batch compute",
        VpcId=vpc, TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(_teardown(
        lambda: _retry_dependency(lambda: ec2.delete_security_group(GroupId=sg)),
        "InvalidGroup.NotFound"))
    return subnets, sg


def _role(ctx, iam, service: str, policy: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy_arn = f"arn:{arn.split(':')[1]}:iam::aws:policy/{policy}"
    iam.attach_role_policy(RoleName=name, PolicyArn=policy_arn)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy_arn),
                             "NoSuchEntity"))
    return name, arn


def _instance_profile(ctx, iam, role_name: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-ip-")[:128]
    arn = iam.create_instance_profile(InstanceProfileName=name)["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=role_name)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=role_name),
        "NoSuchEntity"))
    return arn


def _create_cluster(ctx, eks, name: str, role_arn: str, subnets, mode: str) -> dict:
    """Create the cluster once its role is assumable; its delete waits until it is gone."""
    def delete() -> None:
        eks.delete_cluster(name=name)
        _until(lambda: _cluster_gone(eks, name), bool, f"cluster {name} to be deleted",
               time.monotonic() + 1500)

    ctx.on_cleanup(_teardown(delete, "ResourceNotFoundException"))
    delay = 2.0
    for attempt in range(10):
        try:
            eks.create_cluster(
                name=name, roleArn=role_arn, tags=_TAG,
                resourcesVpcConfig={"subnetIds": subnets, "endpointPublicAccess": True},
                accessConfig={"authenticationMode": mode},
            )
            break
        except ClientError as exc:
            # A new role can be refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    return _until(lambda: eks.describe_cluster(name=name)["cluster"],
                  lambda c: c["status"] == "ACTIVE", f"cluster {name} to become ACTIVE",
                  _deadline(ctx, 1200))


def _cluster_gone(eks, name: str) -> bool:
    try:
        eks.describe_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _describe_ce(batch, name: str) -> list:
    return batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]


def _settled(batch, name: str, deadline: float) -> dict:
    return _until(lambda: _describe_ce(batch, name)[0],
                  lambda ce: ce["status"] in ("VALID", "INVALID"),
                  f"compute environment {name} to settle", deadline)


def _delete_ce(batch, name: str) -> None:
    """Disable, delete and wait until the compute environment no longer lists."""
    end = time.monotonic() + 900
    if not _describe_ce(batch, name):
        return
    _settled(batch, name, end)
    batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
    _until(lambda: _describe_ce(batch, name)[0],
           lambda ce: ce["state"] == "DISABLED" and ce["status"] in ("VALID", "INVALID"),
           f"compute environment {name} to disable", end)
    batch.delete_compute_environment(computeEnvironment=name)
    _until(lambda: _describe_ce(batch, name), lambda ces: not ces,
           f"compute environment {name} to be deleted", end)


def _batch_entry(eks, cluster: str, principal: str):
    try:
        return eks.describe_access_entry(clusterName=cluster, principalArn=principal)["accessEntry"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy",
      "depends:aws-managed-policy:AmazonEKSWorkerNodePolicy")
def run(ctx) -> None:
    """On an API_AND_CONFIG_MAP cluster, desiredState ENABLED makes Batch put its access entry with
    AWSBatchClusterPolicy on the cluster (status ACTIVE); updating to DISABLED removes it (INACTIVE).

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/eks-access-entries.html
    """
    ec2, iam = ctx.client("ec2"), ctx.client("iam")
    eks, batch = ctx.client("eks"), ctx.client("batch")

    subnets, sg = _network(ctx, ec2)
    _, cluster_role = _role(ctx, iam, "eks.amazonaws.com", "AmazonEKSClusterPolicy")
    node_role, _ = _role(ctx, iam, "ec2.amazonaws.com", "AmazonEKSWorkerNodePolicy")
    profile_arn = _instance_profile(ctx, iam, node_role)

    cluster_name = ctx.unique_name("sim2real-xsvc-eks-")[:100]
    cluster = _create_cluster(ctx, eks, cluster_name, cluster_role, subnets, "API_AND_CONFIG_MAP")
    mode = cluster["accessConfig"]["authenticationMode"]
    assert mode == "API_AND_CONFIG_MAP", f"the cluster reports authenticationMode {mode!r}"
    cluster_arn = cluster["arn"]
    partition = cluster_arn.split(":")[1]
    assert re.fullmatch(
        rf"arn:{partition}:eks:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(cluster_name)}",
        cluster_arn), f"cluster ARN has an unexpected form: {cluster_arn!r}"
    batch_principal = f"arn:{partition}:iam::{ctx.account}:{_BATCH_ROLE}"

    ce_name = ctx.unique_name("sim2real-xsvc-ce-")[:128]
    ctx.on_cleanup(lambda: _delete_ce(batch, ce_name))
    delay = 2.0
    for attempt in range(8):
        try:
            created = batch.create_compute_environment(
                computeEnvironmentName=ce_name, type="MANAGED", state="ENABLED", tags=_TAG,
                eksConfiguration={"eksClusterArn": cluster_arn, "kubernetesNamespace": "sim2real-batch",
                                  "accessEntry": {"desiredState": "ENABLED"}},
                computeResources={"type": "EC2", "minvCpus": 0, "maxvCpus": 2,
                                  "instanceTypes": ["m5.large"], "allocationStrategy": "BEST_FIT_PROGRESSIVE", "subnets": subnets,
                                  "securityGroupIds": [sg], "instanceRole": profile_arn},
            )
            break
        except ClientError as exc:
            # On first use Batch creates its service-linked role, which EKS may not accept as an
            # access-entry principal until IAM propagates it.
            err = exc.response["Error"]
            if (err["Code"] != "ClientException" or "principalArn is invalid" not in err.get("Message", "")
                    or attempt == 7):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    assert created["computeEnvironmentName"] == ce_name, f"create answered {created!r}"
    end = _deadline(ctx, 600)
    _settled(batch, ce_name, end)

    ce = _until(lambda: _describe_ce(batch, ce_name)[0],
                lambda c: c.get("eksConfiguration", {}).get("accessEntry", {}).get("status") == "ACTIVE",
                "accessEntry.status ACTIVE", end)
    recorded = ce["eksConfiguration"]["accessEntry"]
    assert recorded == {"desiredState": "ENABLED", "status": "ACTIVE"}, (
        f"the compute environment reports accessEntry {recorded!r}")
    assert ce["eksConfiguration"]["eksClusterArn"] == cluster_arn, (
        f"eksClusterArn read back as {ce['eksConfiguration']['eksClusterArn']!r}")

    entry = _until(lambda: _batch_entry(eks, cluster_name, batch_principal), bool,
                   "the Batch access entry on the cluster", end)
    assert entry["principalArn"] == batch_principal, f"entry principal {entry['principalArn']!r}"
    listed = [a for page in eks.get_paginator("list_access_entries").paginate(clusterName=cluster_name)
              for a in page["accessEntries"]]
    assert batch_principal in listed, f"ListAccessEntries does not list the Batch role: {listed!r}"
    policies = _until(
        lambda: eks.list_associated_access_policies(
            clusterName=cluster_name, principalArn=batch_principal)["associatedAccessPolicies"],
        lambda ps: any(p["policyArn"].endswith(_CLUSTER_POLICY) for p in ps),
        "AWSBatchClusterPolicy on the Batch access entry", end)
    batch_policy = [p for p in policies if p["policyArn"].endswith(_CLUSTER_POLICY)][0]
    assert batch_policy["policyArn"] == f"arn:{partition}:eks::aws:{_CLUSTER_POLICY}", (
        f"associated policy ARN {batch_policy['policyArn']!r}")
    assert batch_policy["accessScope"]["type"] == "cluster", (
        f"AWSBatchClusterPolicy is scoped {batch_policy['accessScope']!r}, not to the cluster")

    batch.update_compute_environment(computeEnvironment=ce_name,
                                     eksConfiguration={"accessEntry": {"desiredState": "DISABLED"}})
    end = _deadline(ctx, 600)
    ce = _until(lambda: _describe_ce(batch, ce_name)[0],
                lambda c: c["status"] in ("VALID", "INVALID")
                and c["eksConfiguration"]["accessEntry"].get("status") == "INACTIVE",
                "accessEntry.status INACTIVE", end)
    recorded = ce["eksConfiguration"]["accessEntry"]
    assert recorded == {"desiredState": "DISABLED", "status": "INACTIVE"}, (
        f"after DISABLED the compute environment reports accessEntry {recorded!r}")
    _until(lambda: _batch_entry(eks, cluster_name, batch_principal), lambda e: e is None,
           "the Batch access entry to leave the cluster", end)
    got = _refusal(lambda: eks.describe_access_entry(clusterName=cluster_name,
                                                     principalArn=batch_principal))
    assert got == ("ResourceNotFoundException", "The requested resource does not exist."), (
        f"reading the removed entry answered {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

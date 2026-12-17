"""api-mode-cluster-refuses-disabled-access-entry."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-mode-cluster-refuses-disabled-access-entry"
GROUP = "cross-service"
SERVICES = ["batch", "eks"]

_TAG = {"sim2real": CHECK}
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_NODE_POLICIES = (
    "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy",
    "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy",
    "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly",
)
_BATCH_CLUSTER_ACCESS_POLICY = "arn:aws:eks::aws:cluster-access-policy/AWSBatchClusterPolicy"
# Zone IDs where EKS does not place a control plane.
_NO_EKS_ZONE_IDS = {"use1-az3", "usw2-az4", "cac1-az3"}
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"
_REFUSED = (
    "ClientException",
    "EKS Access Entry desiredState cannot be DISABLED when cluster authentication mode is API. "
    "Clusters with API authentication mode require an Access Entry for Batch access.",
)


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of a refused call; an accepted call is itself the failure."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, answering {resp!r}")


def _until(read, done, *, budget_s: float, every_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        # poll-interval: control-plane provisioning runs for minutes; a slower read keeps calls few
        time.sleep(every_s)


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 120.0))


def _role(ctx, iam, service: str, policies) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-bek-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in policies:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(
            _teardown(lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity")
        )
    return name, arn


def _node_instance_profile(ctx, iam) -> tuple[str, str]:
    """The node role and its instance profile, which the compute environment names."""
    role_name, role_arn = _role(ctx, iam, "ec2.amazonaws.com", _NODE_POLICIES)
    profile = role_name
    arn = iam.create_instance_profile(
        InstanceProfileName=profile, Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()]
    )["InstanceProfile"]["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=profile), "NoSuchEntity")
    )
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role_name)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.remove_role_from_instance_profile(InstanceProfileName=profile, RoleName=role_name),
            "NoSuchEntity",
        )
    )
    return arn, role_arn


def _network(ctx, ec2) -> tuple[list[str], str]:
    """A VPC of the check's own with subnets in two zones EKS serves, and a security group."""
    spec = [{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": ctx.unique_name("sim2real-bek-")},
                                              {"Key": "sim2real", "Value": CHECK}]}]
    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zones = sorted(
        (z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"] if z["ZoneId"] not in _NO_EKS_ZONE_IDS)
    )
    assert len(zones) >= 2, f"the Region offers {zones!r}; an EKS cluster needs two zones"
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sub = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.71.{i}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sub: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        subnets.append(sub)
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-bek-"), Description="sim2real batch on eks", VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    return subnets, sg


def _cluster_absent(eks, name: str) -> bool:
    try:
        eks.describe_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_cluster(ctx, eks, name: str) -> None:
    try:
        eks.delete_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _until(lambda: _cluster_absent(eks, name), bool, budget_s=1200, every_s=15, what=f"cluster {name} deletion")


def _api_mode_cluster(ctx, eks, role_arn: str, subnets: list[str], sg: str) -> dict:
    name = ctx.unique_name("sim2real-bek-")[:100]
    for attempt in range(10):
        try:
            eks.create_cluster(
                name=name,
                roleArn=role_arn,
                resourcesVpcConfig={"subnetIds": subnets, "securityGroupIds": [sg],
                                    "endpointPublicAccess": True, "endpointPrivateAccess": False},
                accessConfig={"authenticationMode": "API", "bootstrapClusterCreatorAdminPermissions": True},
                tags=dict(_TAG),
            )
            break
        except ClientError as exc:
            # A role created moments ago is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(lambda: _delete_cluster(ctx, eks, name))
    cluster = _until(
        lambda: eks.describe_cluster(name=name)["cluster"],
        lambda c: c["status"] in ("ACTIVE", "FAILED"),
        budget_s=_cap(ctx, 1500), every_s=20, what=f"cluster {name} becoming ACTIVE",
    )
    assert cluster["status"] == "ACTIVE", f"cluster {name} ended {cluster['status']!r}"
    assert cluster["accessConfig"]["authenticationMode"] == "API", (
        f"cluster authentication mode is {cluster['accessConfig']!r}, expected API"
    )
    return cluster


def _token(ctx, cluster_name: str) -> str:
    """A Kubernetes bearer token: a presigned STS GetCallerIdentity bound to the cluster name."""
    from botocore.auth import SigV4QueryAuth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    url = ctx.service_url(f"https://sts.{ctx.region}.amazonaws.com") + "/?Action=GetCallerIdentity&Version=2011-06-15"
    req = AWSRequest(method="GET", url=url, headers={"x-k8s-aws-id": cluster_name})
    SigV4QueryAuth(creds, "sts", ctx.region, expires=60).add_auth(req)
    return "k8s-aws-v1." + base64.urlsafe_b64encode(req.url.encode()).decode().rstrip("=")


def _kubectl(ctx, cluster: dict, ca_path: str, *args: str) -> subprocess.CompletedProcess:
    """One kubectl call against the cluster's published endpoint, with no kubeconfig on disk."""
    flags = ["--server", ctx.endpoint_url(cluster["endpoint"]), "--token", _token(ctx, cluster["name"])]
    flags += ["--insecure-skip-tls-verify"] if ctx.http_verify is False else ["--certificate-authority", ca_path]
    env = dict(ctx.subprocess_env(), KUBECONFIG=os.devnull)
    return subprocess.run(["kubectl", *flags, *args], env=env, capture_output=True, text=True, timeout=90)


def _namespace(ctx, cluster: dict, ns: str) -> None:
    """Create the namespace Batch manages pods in, and read it back with a second kubectl call."""
    pem = base64.b64decode(cluster["certificateAuthority"]["data"])
    if isinstance(ctx.http_verify, str):
        with open(ctx.http_verify, "rb") as fh:
            pem = pem.rstrip(b"\n") + b"\n" + fh.read()
    with tempfile.NamedTemporaryFile("wb", prefix="sim2real-ca-", suffix=".pem", delete=False) as fh:
        fh.write(pem)
        ca_path = fh.name
    ctx.on_cleanup(lambda: os.remove(ca_path))
    for attempt in range(10):
        made = _kubectl(ctx, cluster, ca_path, "create", "namespace", ns)
        if made.returncode == 0:
            break
        transient = any(s in made.stderr.lower() for s in ("no such host", "i/o timeout", "connection refused"))
        if not transient or attempt == 9:
            raise AssertionError(f"{DATAPLANE_MARKER}: kubectl create namespace failed: {made.stderr[-400:]!r}")
        # poll-interval: the published endpoint's DNS name can lag the ACTIVE status; back off
        time.sleep(min(2 ** attempt, 30))
    read = _kubectl(ctx, cluster, ca_path, "get", "namespace", ns, "-o", "jsonpath={.status.phase}")
    assert read.returncode == 0, f"{DATAPLANE_MARKER}: kubectl get namespace failed: {read.stderr[-400:]!r}"
    assert read.stdout.strip() == "Active", f"namespace {ns} reads phase {read.stdout!r}, expected 'Active'"


def _batch_service_linked_role(iam) -> str:
    """Batch's service-linked role, which an EKS compute environment acts as on the cluster."""
    try:
        return iam.get_role(RoleName="AWSServiceRoleForBatch")["Role"]["Arn"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    return iam.create_service_linked_role(AWSServiceName="batch.amazonaws.com")["Role"]["Arn"]


def _environments(batch, name: str) -> list:
    return batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]


def _associated(eks, cluster_name: str, principal: str) -> list[str]:
    """Access policies EKS lists for ``principal``; none while its access entry does not exist."""
    try:
        return [a["policyArn"] for page in eks.get_paginator("list_associated_access_policies").paginate(
            clusterName=cluster_name, principalArn=principal) for a in page["associatedAccessPolicies"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _delete_environment(ctx, batch, name: str) -> None:
    """Disable, delete and wait until DescribeComputeEnvironments no longer lists the environment."""
    if not _environments(batch, name):
        return
    _until(lambda: _environments(batch, name)[0]["status"], lambda s: s in ("VALID", "INVALID"),
           budget_s=600, every_s=5, what=f"environment {name} settling before disable")
    batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
    _until(lambda: _environments(batch, name)[0], lambda e: e["state"] == "DISABLED" and e["status"] != "UPDATING",
           budget_s=600, every_s=5, what=f"environment {name} disabling")
    batch.delete_compute_environment(computeEnvironment=name)
    _until(lambda: _environments(batch, name), lambda es: not es, budget_s=900, every_s=5,
           what=f"environment {name} deletion")


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:negative-classes",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "depends:aws-managed-policy:AmazonEKSWorkerNodePolicy",
    "depends:aws-managed-policy:AmazonEKS_CNI_Policy",
    "depends:aws-managed-policy:AmazonEC2ContainerRegistryReadOnly",
    "dp:native",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """On an API-only EKS cluster Batch refuses accessEntry desiredState DISABLED on create and update,
    while ENABLED yields a VALID environment sharing the Batch-managed access entry EKS lists.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/eks-access-entries.html
    """
    from fidelity_tests_runner import require_tools

    require_tools("kubectl")
    iam, ec2, eks, batch = ctx.client("iam"), ctx.client("ec2"), ctx.client("eks"), ctx.client("batch")

    slr_arn = _batch_service_linked_role(iam)
    profile_arn, node_role_arn = _node_instance_profile(ctx, iam)
    _, cluster_role_arn = _role(ctx, iam, "eks.amazonaws.com", (_CLUSTER_POLICY,))
    subnets, sg = _network(ctx, ec2)
    cluster = _api_mode_cluster(ctx, eks, cluster_role_arn, subnets, sg)
    eks.create_access_entry(clusterName=cluster["name"], principalArn=node_role_arn, type="EC2_LINUX",
                            tags=dict(_TAG))
    ns = ctx.unique_name("sim2real-bek-").lower()[:60]
    _namespace(ctx, cluster, ns)

    ce = ctx.unique_name("sim2real-bek-")[:128]
    seed = ctx.unique_name("sim2real-bek-")[:128]

    def create(desired: str, name: str = ce):
        return batch.create_compute_environment(
            computeEnvironmentName=name,
            type="MANAGED",
            state="ENABLED",
            eksConfiguration={"eksClusterArn": cluster["arn"], "kubernetesNamespace": ns,
                              "accessEntry": {"desiredState": desired}},
            computeResources={"type": "EC2", "allocationStrategy": "BEST_FIT_PROGRESSIVE", "minvCpus": 0,
                              "maxvCpus": 2, "instanceTypes": ["m5.large"],
                              "subnets": subnets, "securityGroupIds": [sg], "instanceRole": profile_arn},
            tags=dict(_TAG),
        )

    ctx.on_cleanup(lambda: _delete_environment(ctx, batch, ce))
    refused = _refusal(lambda: create("DISABLED"))
    assert refused == _REFUSED, f"create with desiredState DISABLED answered {refused!r}"
    assert _environments(batch, ce) == [], f"the refused create left environment {ce} behind"

    # Batch's access entry is per cluster and shared by its environments; a first environment
    # provisions it, so the graded environment validates only once the policy association exists.
    ctx.on_cleanup(lambda: _delete_environment(ctx, batch, seed))
    create("ENABLED", seed)
    _until(lambda: _associated(eks, cluster["name"], slr_arn), lambda a: _BATCH_CLUSTER_ACCESS_POLICY in a,
           budget_s=_cap(ctx, 600), every_s=10, what="EKS listing Batch's access policy association")
    _until(lambda: _environments(batch, seed)[0]["status"], lambda s: s in ("VALID", "INVALID"),
           budget_s=_cap(ctx, 900), every_s=5, what=f"environment {seed} settling")

    made = create("ENABLED")
    assert made["computeEnvironmentName"] == ce, f"create answered name {made['computeEnvironmentName']!r}"
    env = _until(lambda: _environments(batch, ce)[0], lambda e: e["status"] in ("VALID", "INVALID"),
                 budget_s=_cap(ctx, 900), every_s=5, what=f"environment {ce} settling")
    assert env["status"] == "VALID", f"environment {ce} is {env['status']!r}: {env.get('statusReason')!r}"
    entry = _until(lambda: _environments(batch, ce)[0]["eksConfiguration"]["accessEntry"],
                   lambda a: a.get("status") == "ACTIVE", budget_s=_cap(ctx, 300), every_s=5,
                   what="the Batch-managed access entry becoming ACTIVE")
    assert entry == {"desiredState": "ENABLED", "status": "ACTIVE"}, f"accessEntry reads {entry!r}"

    principals = [p for page in eks.get_paginator("list_access_entries").paginate(clusterName=cluster["name"])
                  for p in page["accessEntries"]]
    assert slr_arn in principals, f"EKS lists access entries {principals!r}, none for Batch's role"
    associated = _associated(eks, cluster["name"], slr_arn)
    assert _BATCH_CLUSTER_ACCESS_POLICY in associated, f"Batch's entry carries policies {associated!r}"

    refused_update = _refusal(lambda: batch.update_compute_environment(
        computeEnvironment=ce, eksConfiguration={"accessEntry": {"desiredState": "DISABLED"}}))
    assert refused_update == _REFUSED, f"update to desiredState DISABLED answered {refused_update!r}"
    after = _environments(batch, ce)[0]["eksConfiguration"]["accessEntry"]
    assert after == {"desiredState": "ENABLED", "status": "ACTIVE"}, (
        f"after the refused update accessEntry reads {after!r}"
    )
    still = [p for page in eks.get_paginator("list_access_entries").paginate(clusterName=cluster["name"])
             for p in page["accessEntries"]]
    assert slr_arn in still, f"after the refused update EKS lists access entries {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

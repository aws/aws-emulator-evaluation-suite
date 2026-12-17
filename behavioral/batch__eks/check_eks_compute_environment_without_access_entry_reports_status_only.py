"""eks-compute-environment-without-access-entry-reports-status-only."""
from __future__ import annotations

import base64
import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4QueryAuth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eks-compute-environment-without-access-entry-reports-status-only"
GROUP = "eks-access-entry"
SERVICES = ["batch", "eks"]

_CLUSTER_POLICY = "AmazonEKSClusterPolicy"
_NAMESPACE = "sim2real-jobs"
_BATCH_USER = "aws-batch"
# The API server answers 401 or 403 until the creator's access entry takes effect.
_ACCESS_PENDING = frozenset({401, 403})
_EKS_UNSUPPORTED_AZ_IDS = {"use1-az3", "usw1-az2", "usw2-az4", "cac1-az3", "cac1-az4"}


def _teardown(undo, *not_found):
    """A cleanup running undo(); only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what, budget_s):
    """Poll read() until done(value); back off from 2 s; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}; last={value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _budget(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(30.0, min(want, left - 420.0))


def _role(ctx, iam, name, service, managed=None):
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if managed:
        policy_arn = f"arn:{arn.split(':')[1]}:iam::aws:policy/{managed}"
        iam.attach_role_policy(RoleName=name, PolicyArn=policy_arn)
        ctx.on_cleanup(
            _teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy_arn), "NoSuchEntity")
        )
    return arn


def _delete_cluster(eks, name):
    eks.delete_cluster(name=name)
    deadline = time.monotonic() + 900
    delay = 2.0
    while time.monotonic() < deadline:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)
    raise AssertionError(f"cluster {name} still present after 900s of deletion")


def _delete_compute_environment(batch, name):
    batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
    deadline = time.monotonic() + 300
    deleted = False
    delay = 2.0
    while time.monotonic() < deadline:
        envs = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
        if not envs:
            return
        if not deleted and envs[0]["state"] == "DISABLED" and envs[0]["status"] in ("VALID", "INVALID"):
            batch.delete_compute_environment(computeEnvironment=name)
            deleted = True
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
    raise AssertionError(f"compute environment {name} still present after 300s of deletion")


def _ssl_context(ca_pem):
    return ssl.create_default_context(cadata=ca_pem)


def _k8s_token(ctx, cluster_name):
    """The bearer token EKS accepts: a presigned GetCallerIdentity URL bound to the cluster name."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    base = ctx.service_url(f"https://sts.{ctx.region}.amazonaws.com")
    req = AWSRequest(
        method="GET",
        url=f"{base}/?Action=GetCallerIdentity&Version=2011-06-15",
        headers={"x-k8s-aws-id": cluster_name},
    )
    SigV4QueryAuth(creds, "sts", ctx.region, expires=60).add_auth(req)
    return "k8s-aws-v1." + base64.urlsafe_b64encode(req.url.encode()).decode().rstrip("=")


def _k8s_create(ctx, cluster, path, manifest, attempts=1):
    """POST one object to the cluster's Kubernetes API; retry only while the creator's access lands."""
    url = ctx.endpoint_url(cluster["endpoint"]).rstrip("/") + path
    context = _ssl_context(base64.b64decode(cluster["certificateAuthority"]["data"]).decode("ascii"))
    last = None
    for attempt in range(attempts):
        req = urllib.request.Request(url, data=json.dumps(manifest).encode(), method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("Authorization", "Bearer " + _k8s_token(ctx, cluster["name"]))
        try:
            with urllib.request.urlopen(req, timeout=30, context=context) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            last = (exc.code, exc.read().decode("utf-8", "replace")[:300])
            if exc.code not in _ACCESS_PENDING:
                break
        except OSError as exc:
            last = repr(exc)
        time.sleep(min(2 * 2**attempt, 20))
    raise AssertionError(f"creating {path} {manifest['metadata']['name']} failed: {last!r}")


def _grant_batch_through_configmap(ctx, cluster, partition):
    """Namespace, the RBAC roles Batch needs, and the aws-auth mapping of its service-linked role."""
    rbac = "rbac.authorization.k8s.io/v1"
    subject = [{"kind": "User", "name": _BATCH_USER, "apiGroup": "rbac.authorization.k8s.io"}]
    _k8s_create(ctx, cluster, "/api/v1/namespaces",
                {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": _NAMESPACE}}, attempts=10)
    read = ["get", "list", "watch"]
    _k8s_create(ctx, cluster, "/apis/rbac.authorization.k8s.io/v1/clusterroles", {
        "apiVersion": rbac, "kind": "ClusterRole", "metadata": {"name": "sim2real-batch-cluster"},
        "rules": [
            {"apiGroups": [""], "resources": ["namespaces"], "verbs": ["get"]},
            {"apiGroups": [""], "resources": ["nodes", "pods", "configmaps"], "verbs": read},
            {"apiGroups": [""], "resources": ["events"], "verbs": ["list"]},
            {"apiGroups": ["apps"], "resources": ["daemonsets", "deployments", "statefulsets", "replicasets"],
             "verbs": read},
            {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterroles", "clusterrolebindings"],
             "verbs": ["get", "list"]},
        ],
    })
    _k8s_create(ctx, cluster, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", {
        "apiVersion": rbac, "kind": "ClusterRoleBinding", "metadata": {"name": "sim2real-batch-cluster"},
        "subjects": subject,
        "roleRef": {"kind": "ClusterRole", "name": "sim2real-batch-cluster", "apiGroup": "rbac.authorization.k8s.io"},
    })
    ns_path = f"/apis/rbac.authorization.k8s.io/v1/namespaces/{_NAMESPACE}"
    _k8s_create(ctx, cluster, ns_path + "/roles", {
        "apiVersion": rbac, "kind": "Role", "metadata": {"name": "sim2real-batch-pods", "namespace": _NAMESPACE},
        "rules": [
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["create", "get", "list", "watch", "delete", "patch"]},
            {"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["get", "list"]},
            {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles", "rolebindings"],
             "verbs": ["get", "list"]},
        ],
    })
    _k8s_create(ctx, cluster, ns_path + "/rolebindings", {
        "apiVersion": rbac, "kind": "RoleBinding",
        "metadata": {"name": "sim2real-batch-pods", "namespace": _NAMESPACE},
        "subjects": subject,
        "roleRef": {"kind": "Role", "name": "sim2real-batch-pods", "apiGroup": "rbac.authorization.k8s.io"},
    })
    # aws-auth names a service-linked role without its path.
    role_arn = f"arn:{partition}:iam::{ctx.account}:role/AWSServiceRoleForBatch"
    _k8s_create(ctx, cluster, "/api/v1/namespaces/kube-system/configmaps", {
        "apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "aws-auth", "namespace": "kube-system"},
        "data": {"mapRoles": f"- rolearn: {role_arn}\n  username: {_BATCH_USER}\n"},
    })


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:representation",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """An EKS compute environment created without accessEntry reports accessEntry.status alone while one
    given a desiredState echoes it, and on an API_AND_CONFIG_MAP cluster whose aws-auth ConfigMap maps
    Batch's role, Batch adds no access entry to EKS.
    """
    iam = ctx.client("iam")
    eks = ctx.client("eks")
    batch = ctx.client("batch")
    ec2 = ctx.client("ec2")
    net = ctx.network()

    cluster_role = _role(ctx, iam, ctx.unique_name("sim2real-xsvc-ekscl-"), "eks.amazonaws.com", _CLUSTER_POLICY)
    partition = cluster_role.split(":")[1]
    node_role = ctx.unique_name("sim2real-xsvc-node-")
    _role(ctx, iam, node_role, "ec2.amazonaws.com")
    profile_arn = iam.create_instance_profile(
        InstanceProfileName=node_role, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=node_role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:instance-profile/{re.escape(node_role)}", profile_arn), (
        f"instance profile ARN has an unexpected form: {profile_arn!r}"
    )
    iam.add_role_to_instance_profile(InstanceProfileName=node_role, RoleName=node_role)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.remove_role_from_instance_profile(InstanceProfileName=node_role, RoleName=node_role),
            "NoSuchEntity",
        )
    )

    subnets = ec2.describe_subnets(SubnetIds=net.subnet_ids)["Subnets"]
    by_az = {}
    for sn in sorted(subnets, key=lambda s: s["AvailabilityZone"]):
        if sn["AvailabilityZoneId"] not in _EKS_UNSUPPORTED_AZ_IDS:
            by_az.setdefault(sn["AvailabilityZone"], sn["SubnetId"])
    subnet_ids = [by_az[az] for az in sorted(by_az)][:2]
    assert len(subnet_ids) == 2, f"need subnets in two EKS-supported zones, found {by_az!r}"

    cluster_name = ctx.unique_name("sim2real-xsvc-eks-")
    for attempt in range(10):
        try:
            eks.create_cluster(
                name=cluster_name,
                roleArn=cluster_role,
                resourcesVpcConfig={"subnetIds": subnet_ids, "endpointPublicAccess": True},
                accessConfig={
                    "authenticationMode": "API_AND_CONFIG_MAP",
                    "bootstrapClusterCreatorAdminPermissions": True,
                },
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 20))
    ctx.on_cleanup(_teardown(lambda: _delete_cluster(eks, cluster_name), "ResourceNotFoundException"))

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-ce-"),
        Description="sim2real batch eks compute environment",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound"))

    cluster = _until(
        lambda: eks.describe_cluster(name=cluster_name)["cluster"],
        lambda c: c["status"] in ("ACTIVE", "FAILED"),
        f"cluster {cluster_name} ACTIVE",
        _budget(ctx, 1200.0),
    )
    assert cluster["status"] == "ACTIVE", f"cluster ended {cluster['status']!r}"
    assert re.fullmatch(
        rf"arn:{partition}:eks:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(cluster_name)}", cluster["arn"]
    ), f"cluster ARN has an unexpected form: {cluster['arn']!r}"
    assert re.fullmatch(r"https://[A-Za-z0-9.-]+", cluster["endpoint"]), (
        f"cluster endpoint should be an https URL with no path: {cluster['endpoint']!r}"
    )
    ca_pem = base64.b64decode(cluster["certificateAuthority"]["data"]).decode("ascii")
    assert ca_pem.startswith("-----BEGIN CERTIFICATE-----\n"), "certificate authority data is not a PEM certificate"
    mode = cluster["accessConfig"]["authenticationMode"]
    assert mode == "API_AND_CONFIG_MAP", f"cluster authentication mode: expected API_AND_CONFIG_MAP, got {mode!r}"
    _grant_batch_through_configmap(ctx, cluster, partition)

    def create(name, access_entry):
        eks_config = {"eksClusterArn": cluster["arn"], "kubernetesNamespace": _NAMESPACE}
        if access_entry is not None:
            eks_config["accessEntry"] = access_entry
        batch.create_compute_environment(
            computeEnvironmentName=name,
            type="MANAGED",
            state="ENABLED",
            eksConfiguration=eks_config,
            computeResources={
                "type": "EC2",
                "allocationStrategy": "BEST_FIT_PROGRESSIVE",
                "minvCpus": 0,
                "maxvCpus": 2,
                "instanceTypes": ["m5.large"],
                "subnets": subnet_ids,
                "securityGroupIds": [group_id],
                "instanceRole": profile_arn,
            },
            tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(lambda n=name: _delete_compute_environment(batch, n))

    plain = ctx.unique_name("sim2real-xsvc-plain-")
    create(plain, None)
    stated = ctx.unique_name("sim2real-xsvc-stated-")
    create(stated, {"desiredState": "INHERIT_FROM_CLUSTER"})

    def read(name):
        envs = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
        return envs[0] if envs else None

    final = {}
    for name in (plain, stated):
        env = _until(
            lambda n=name: read(n),
            lambda e: e is not None and e["status"] in ("VALID", "INVALID"),
            f"compute environment {name} VALID",
            _budget(ctx, 300.0),
        )
        assert env["status"] == "VALID", f"{name} ended {env['status']!r}: {env.get('statusReason')!r}"
        final[name] = env

    entry = final[plain]["eksConfiguration"].get("accessEntry")
    assert entry == {"status": "INACTIVE"}, f"no accessEntry given: expected status alone, got {entry!r}"
    stated_entry = final[stated]["eksConfiguration"].get("accessEntry")
    assert stated_entry == {"desiredState": "INHERIT_FROM_CLUSTER", "status": "INACTIVE"}, (
        f"desiredState given: expected it echoed beside status, got {stated_entry!r}"
    )

    principals = []
    for page in eks.get_paginator("list_access_entries").paginate(clusterName=cluster_name):
        principals.extend(page["accessEntries"])
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    kind, _, rest = caller.split(":", 5)[5].partition("/")
    if kind == "assumed-role":
        role = re.escape(rest.split("/")[0])
        creator_form = rf"arn:{partition}:iam::{ctx.account}:role/(?:[\w+=,.@-]+/)*{role}"
    else:
        creator_form = re.escape(caller)
    creator = [p for p in principals if re.fullmatch(creator_form, p)]
    assert len(creator) == 1, (
        f"the cluster creator's own IAM principal should hold exactly one access entry; "
        f"{len(creator)} of {len(principals)} entries match it"
    )
    batch_entries = [p for p in principals if p.endswith("/AWSServiceRoleForBatch")]
    assert batch_entries == [], (
        f"Batch should add no access entry on a ConfigMap-mode cluster; {len(principals)} entries, "
        f"Batch ones {batch_entries!r}, caller form {caller.split(':')[2]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

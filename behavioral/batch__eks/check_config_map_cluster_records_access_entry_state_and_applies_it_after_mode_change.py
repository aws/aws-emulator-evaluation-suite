"""config-map-cluster-records-access-entry-state-and-applies-it-after-mode-change."""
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

CHECK = "config-map-cluster-records-access-entry-state-and-applies-it-after-mode-change"
GROUP = "access-entry"
SERVICES = ["batch", "eks"]

_CLUSTER_UP_S = 1500.0
_CLUSTER_GONE_S = 900.0
_CE_SETTLE_S = 600.0
# Zone ids where EKS does not place a control plane.
_NO_EKS_ZONE_IDS = frozenset({"use1-az3", "usw1-az2", "usw2-az4", "cac1-az3", "cac1-az4"})
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_TAG = {"sim2real": "batch-eks-configmap"}
_MODE_CHANGE_S = 1500.0


def _cap(ctx, want_s: float, margin_s: float = 120.0) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - margin_s))


def _until(read, done, *, budget_s: float, what: str):
    """Poll ``read`` until ``done`` holds, backing off from 2 s; raise when the budget runs out.

    A readiness wait only, never the graded claim: a timeout here is a harness failure.
    """
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _role(ctx, prefix: str, service: str, managed: str | None = None) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name(prefix)[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=managed)
        ctx.on_cleanup(
            lambda: _gone_ok(
                lambda: iam.detach_role_policy(RoleName=name, PolicyArn=managed), "NoSuchEntity"
            )
        )
    return arn if managed else name


def _gone_ok(undo, *not_found: str) -> None:
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
            raise


def _node_profile(ctx) -> str:
    """An instance profile for the compute environment's nodes; no instance is launched."""
    iam = ctx.client("iam")
    role_name = _role(ctx, "sim2real-xsvc-bek-node-", "ec2.amazonaws.com")
    profile = ctx.unique_name("sim2real-xsvc-bek-prof-")[:128]
    arn = iam.create_instance_profile(
        InstanceProfileName=profile, Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()]
    )["InstanceProfile"]["Arn"]
    ctx.on_cleanup(
        lambda: _gone_ok(
            lambda: iam.delete_instance_profile(InstanceProfileName=profile), "NoSuchEntity"
        )
    )
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role_name)
    ctx.on_cleanup(
        lambda: _gone_ok(
            lambda: iam.remove_role_from_instance_profile(
                InstanceProfileName=profile, RoleName=role_name
            ),
            "NoSuchEntity",
        )
    )
    return arn


def _two_subnets(ctx) -> list[str]:
    net = ctx.network()
    rows = ctx.client("ec2").describe_subnets(SubnetIds=list(net.subnet_ids))["Subnets"]
    by_zone: dict[str, str] = {}
    for row in sorted(rows, key=lambda r: r["AvailabilityZone"]):
        if row["AvailabilityZoneId"] not in _NO_EKS_ZONE_IDS:
            by_zone.setdefault(row["AvailabilityZone"], row["SubnetId"])
    assert len(by_zone) >= 2, f"EKS needs two supported zones; the network offers {sorted(by_zone)!r}"
    return [by_zone[z] for z in sorted(by_zone)][:2]


def _cluster_state(eks, name: str) -> str:
    try:
        return eks.describe_cluster(name=name)["cluster"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _drop_cluster(ctx, eks, name: str) -> None:
    _gone_ok(lambda: eks.delete_cluster(name=name), "ResourceNotFoundException")
    _until(
        lambda: _cluster_state(eks, name),
        lambda s: s == "GONE",
        budget_s=_CLUSTER_GONE_S,
        what=f"cluster {name} deleted",
    )


def _cluster(ctx, mode: str) -> dict:
    eks = ctx.client("eks")
    role_arn = _role(
        ctx,
        "sim2real-xsvc-bek-ctl-",
        "eks.amazonaws.com",
        "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy",
    )
    subnets = _two_subnets(ctx)
    name = ctx.unique_name("sim2real-xsvc-bek-")[:100]
    for attempt in range(10):
        try:
            eks.create_cluster(
                name=name,
                roleArn=role_arn,
                resourcesVpcConfig={
                    "subnetIds": subnets,
                    "endpointPublicAccess": True,
                    "endpointPrivateAccess": True,
                },
                accessConfig={
                    "authenticationMode": mode,
                    "bootstrapClusterCreatorAdminPermissions": True,
                },
                tags=dict(_TAG),
            )
            break
        except ClientError as exc:
            # A new cluster role is refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 20.0))
    ctx.on_cleanup(lambda: _drop_cluster(ctx, eks, name))
    cluster = _until(
        lambda: eks.describe_cluster(name=name)["cluster"],
        lambda c: c["status"] in ("ACTIVE", "FAILED"),
        budget_s=_cap(ctx, _CLUSTER_UP_S),
        what=f"cluster {name} ACTIVE",
    )
    assert cluster["status"] == "ACTIVE", f"cluster ended {cluster['status']!r}: {cluster.get('health')!r}"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:eks:{ctx.region}:{ctx.account}:cluster/{re.escape(name)}", cluster["arn"]
    ), "describe_cluster returned a cluster arn of an unexpected shape"
    assert cluster["endpoint"].startswith("https://"), "the cluster endpoint is not an https URL"
    return cluster


def _describe_ce(batch, name: str) -> dict | None:
    envs = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    live = [e for e in envs if e.get("status") != "DELETED"]
    return live[0] if live else None


def _drop_ce(batch, name: str) -> None:
    env = _until(
        lambda: _describe_ce(batch, name),
        lambda e: e is None or e["status"] in ("VALID", "INVALID"),
        budget_s=_CE_SETTLE_S,
        what=f"compute environment {name} settled before delete",
    )
    if env is None:
        return
    if env["state"] != "DISABLED":
        batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
        _until(
            lambda: _describe_ce(batch, name),
            lambda e: e is None or (e["state"] == "DISABLED" and e["status"] in ("VALID", "INVALID")),
            budget_s=_CE_SETTLE_S,
            what=f"compute environment {name} disabled",
        )
    batch.delete_compute_environment(computeEnvironment=name)
    _until(
        lambda: _describe_ce(batch, name),
        lambda e: e is None,
        budget_s=_CE_SETTLE_S,
        what=f"compute environment {name} deleted",
    )


def _ce_request(name: str, cluster: dict, profile_arn: str, desired: str) -> dict:
    vpc = cluster["resourcesVpcConfig"]
    return {
        "computeEnvironmentName": name,
        "type": "MANAGED",
        "state": "ENABLED",
        "eksConfiguration": {
            "eksClusterArn": cluster["arn"],
            "kubernetesNamespace": "sim2real-batch",
            "accessEntry": {"desiredState": desired},
        },
        "computeResources": {
            "type": "EC2",
            "allocationStrategy": "BEST_FIT_PROGRESSIVE",
            "minvCpus": 0,
            "maxvCpus": 2,
            "instanceTypes": ["m5.large"],
            "subnets": list(vpc["subnetIds"]),
            "securityGroupIds": [vpc["clusterSecurityGroupId"]],
            "instanceRole": profile_arn,
            "ec2Configuration": [{"imageType": "EKS_AL2023"}],
        },
        "tags": dict(_TAG),
    }


def _access_principals(eks, cluster_name: str) -> list[str]:
    pages = eks.get_paginator("list_access_entries").paginate(clusterName=cluster_name)
    return [arn for page in pages for arn in page["accessEntries"]]


def _ssl_context(verify, cluster: dict):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context(
        cadata=base64.b64decode(cluster["certificateAuthority"]["data"]).decode("ascii")
    )


def _bearer(ctx, cluster_name: str) -> str:
    """A Kubernetes token: a presigned STS GetCallerIdentity URL bound to the cluster name."""
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    base = ctx.service_url(f"https://sts.{ctx.region}.amazonaws.com")
    req = AWSRequest(
        method="GET",
        url=f"{base}/?Action=GetCallerIdentity&Version=2011-06-15",
        headers={"x-k8s-aws-id": cluster_name},
    )
    SigV4QueryAuth(creds, "sts", ctx.region, expires=60).add_auth(req)
    return "k8s-aws-v1." + base64.urlsafe_b64encode(req.url.encode()).decode().rstrip("=")


def _kube(ctx, cluster: dict, method: str, path: str, body: dict | None = None):
    """(status, body) of one call to the cluster's Kubernetes API as the cluster creator."""
    target, route = ctx.endpoint_route(cluster["endpoint"].rstrip("/") + path)
    data = None if body is None else json.dumps(body).encode()
    headers = {
        **route,
        "Accept": "application/json",
        "Authorization": "Bearer " + _bearer(ctx, cluster["name"]),
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(target, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(
            req, timeout=45, context=_ssl_context(ctx.http_verify, cluster)
        ) as resp:
            raw = resp.read().decode()
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")[:400]


def _map_batch_role(ctx, cluster: dict) -> int:
    """Map the Batch service-linked role in aws-auth, the ConfigMap path Batch authenticates by."""
    roles = (
        f"- rolearn: arn:aws:iam::{ctx.account}:role/AWSServiceRoleForBatch\n"
        "  username: aws-batch\n"
    )
    doc = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "aws-auth", "namespace": "kube-system"},
        "data": {"mapRoles": roles},
    }
    for attempt in range(10):
        status, answer = _kube(ctx, cluster, "POST", "/api/v1/namespaces/kube-system/configmaps", doc)
        # The new API server can refuse a token for a few seconds after ACTIVE.
        if status != 401 or attempt == 9:
            break
        time.sleep(min(2.0 * 2**attempt, 20.0))
    assert status == 201, f"creating aws-auth answered {status}: {answer!r}"
    return status


@tags(
    "axis:rejection",
    "cap:c4",
    "concern:negative-classes",
    "concern:representation",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """On a CONFIG_MAP cluster Batch records accessEntry ENABLED without creating an access entry; after the
    cluster moves to API_AND_CONFIG_MAP the recorded value takes effect only on the next update naming it.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/eks-access-entries.html
    """
    batch = ctx.client("batch")
    eks = ctx.client("eks")
    profile_arn = _node_profile(ctx)
    cluster = _cluster(ctx, "CONFIG_MAP")
    assert cluster["accessConfig"]["authenticationMode"] == "CONFIG_MAP", (
        f"cluster reports {cluster['accessConfig']!r}"
    )
    _map_batch_role(ctx, cluster)
    batch_principal = (
        f"arn:aws:iam::{ctx.account}:role/aws-service-role/batch.amazonaws.com/AWSServiceRoleForBatch"
    )

    ce_name = ctx.unique_name("sim2real-xsvc-bec-ce-")[:128]
    batch.create_compute_environment(**_ce_request(ce_name, cluster, profile_arn, "ENABLED"))
    ctx.on_cleanup(lambda: _drop_ce(batch, ce_name))
    env = _until(
        lambda: _describe_ce(batch, ce_name),
        lambda e: e is not None and e["status"] in ("VALID", "INVALID"),
        budget_s=_cap(ctx, _CE_SETTLE_S),
        what=f"compute environment {ce_name} settled",
    )
    assert env["status"] == "VALID", f"compute environment settled {env['status']!r}: {env.get('statusReason')!r}"
    assert env["eksConfiguration"]["accessEntry"] == {"desiredState": "ENABLED", "status": "INACTIVE"}, (
        f"on CONFIG_MAP the accessEntry reads {env['eksConfiguration']['accessEntry']!r}"
    )
    try:
        listed = _access_principals(eks, cluster["name"])
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        raise AssertionError(f"a CONFIG_MAP cluster listed access entries: {listed!r}")
    assert code == "InvalidRequestException", f"listing access entries on CONFIG_MAP gave {code!r}"
    assert message == (
        "The cluster's authentication mode must be set to one of [API, API_AND_CONFIG_MAP] "
        "to perform this operation."
    ), f"listing access entries on CONFIG_MAP said {message!r}"

    update_id = eks.update_cluster_config(
        name=cluster["name"], accessConfig={"authenticationMode": "API_AND_CONFIG_MAP"}
    )["update"]["id"]
    assert re.fullmatch(_UUID, update_id), "update_cluster_config returned an update id that is not a UUID"
    update = _until(
        lambda: eks.describe_update(name=cluster["name"], updateId=update_id)["update"],
        lambda u: u["status"] in ("Successful", "Failed", "Cancelled"),
        budget_s=_cap(ctx, _MODE_CHANGE_S),
        what="authentication mode update finished",
    )
    assert update["status"] == "Successful", f"mode update ended {update['status']!r}: {update.get('errors')!r}"
    held = _describe_ce(batch, ce_name)["eksConfiguration"]["accessEntry"]
    assert held == {"desiredState": "ENABLED", "status": "INACTIVE"}, (
        f"before any Batch call names desiredState, the accessEntry reads {held!r}"
    )
    before = _access_principals(eks, cluster["name"])
    assert batch_principal not in before, (
        f"the mode change alone created the Batch access entry: {len(before)} entries listed"
    )

    batch.update_compute_environment(
        computeEnvironment=ce_name, eksConfiguration={"accessEntry": {"desiredState": "ENABLED"}}
    )
    env = _until(
        lambda: _describe_ce(batch, ce_name),
        lambda e: e["status"] in ("VALID", "INVALID")
        and e["eksConfiguration"]["accessEntry"].get("status") == "ACTIVE",
        budget_s=_cap(ctx, _CE_SETTLE_S),
        what=f"compute environment {ce_name} accessEntry ACTIVE after the update",
    )
    assert env["status"] == "VALID", f"after the update the environment is {env['status']!r}"
    assert env["eksConfiguration"]["accessEntry"] == {"desiredState": "ENABLED", "status": "ACTIVE"}, (
        f"after the update the accessEntry reads {env['eksConfiguration']['accessEntry']!r}"
    )
    _until(
        lambda: _access_principals(eks, cluster["name"]),
        lambda p: batch_principal in p,
        budget_s=_cap(ctx, 300.0),
        what="the Batch service-linked role's access entry listed on the cluster",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

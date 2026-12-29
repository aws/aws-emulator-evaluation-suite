"""create-virtual-cluster-absent-namespace-rejected."""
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

CHECK = "create-virtual-cluster-absent-namespace-rejected"
GROUP = "cross-service"
SERVICES = ["eks", "emr-containers"]

CLUSTER_ACTIVE_TIMEOUT_S = 1200
CLUSTER_DELETE_TIMEOUT_S = 900
VC_ADMIT_TIMEOUT_S = 420
VC_SETTLE_TIMEOUT_S = 120
CONTROL_NAMESPACE = "default"
RESOURCE_ID = re.compile(r"[0-9a-z]{1,64}")


def _ssl_context(verify, ca_pem):
    if verify is False:
        return ssl._create_unverified_context()
    context = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    context.load_verify_locations(cadata=ca_pem)
    return context


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60))


def _refusal(fn):
    """(code, message) of the ClientError fn raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _bearer(ctx, cluster_name):
    """A presigned STS GetCallerIdentity bound to the cluster name, as the EKS authenticator reads it."""
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    sts = ctx.service_url(f"https://sts.{ctx.region}.amazonaws.com").rstrip("/")
    req = AWSRequest(
        method="GET",
        url=f"{sts}/?Action=GetCallerIdentity&Version=2011-06-15",
        headers={"x-k8s-aws-id": cluster_name},
    )
    SigV4QueryAuth(creds, "sts", ctx.region, expires=60).add_auth(req)
    return "k8s-aws-v1." + base64.urlsafe_b64encode(req.url.encode()).decode().rstrip("=")


def _kube(ctx, api, method, path, body=None):
    """One Kubernetes API call as the cluster creator: (status, parsed body)."""
    base, ca_pem, cluster_name = api
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base.rstrip("/") + path, data=data, method=method)
    req.add_header("Accept", "application/json")
    req.add_header("Authorization", "Bearer " + _bearer(ctx, cluster_name))
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(
            req, timeout=30, context=_ssl_context(ctx.http_verify, ca_pem)
        ) as resp:
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as exc:
        text = exc.read().decode("utf-8", "replace")[:300]
        raise AssertionError(f"{method} {path} answered HTTP {exc.code}: {text!r}") from exc


def _provider(cluster_name, namespace):
    return {"type": "EKS", "id": cluster_name, "info": {"eksInfo": {"namespace": namespace}}}


def _admit(ctx, emrc, name, cluster_name, namespace):
    """CreateVirtualCluster, retried while EMR on EKS is still gaining access to the cluster: it
    answers that the cluster is unreachable, then that the namespace is missing, until it can read it.
    Registers the new virtual cluster's delete and returns its id."""
    waiting = (
        "is not reachable as its connection is currently being updated",
        f"Required resource {namespace} not found on the cluster.",
    )
    deadline = time.monotonic() + _cap(ctx, VC_ADMIT_TIMEOUT_S)
    pause = 2.0
    for _ in range(25):
        try:
            vc_id = emrc.create_virtual_cluster(
                name=name,
                clientToken=name,
                containerProvider=_provider(cluster_name, namespace),
                tags={"sim2real": CHECK},
            )["id"]
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if not any(w in message for w in waiting) or time.monotonic() > deadline:
                raise
        else:
            ctx.on_cleanup(lambda v=vc_id: _drop_vc(emrc, v))
            assert RESOURCE_ID.fullmatch(vc_id), (
                f"CreateVirtualCluster returned id {vc_id!r}, not 1-64 of [0-9a-z]"
            )
            return vc_id
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)
    raise AssertionError(f"CreateVirtualCluster for {namespace!r} was refused on every attempt")


def _drop_vc(emrc, vc_id):
    try:
        emrc.delete_virtual_cluster(id=vc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _live_vcs(emrc, cluster_name):
    """name -> namespace of the virtual clusters on this EKS cluster that are not terminated."""
    found = {}
    for page in emrc.get_paginator("list_virtual_clusters").paginate(
        containerProviderId=cluster_name,
        containerProviderType="EKS",
        states=["RUNNING", "TERMINATING", "ARRESTED"],
    ):
        for vc in page["virtualClusters"]:
            found[vc["name"]] = vc["containerProvider"]["info"]["eksInfo"]["namespace"]
    return found


def _until(read, done, budget_s, label):
    deadline = time.monotonic() + budget_s
    pause = 2.0
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: still {value!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
        value = read()
    return value


def _delete_cluster(eks, name):
    try:
        eks.delete_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + CLUSTER_DELETE_TIMEOUT_S
    pause = 2.0
    while True:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"EKS cluster {name} still present after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateVirtualCluster naming a namespace the EKS cluster lacks fails ValidationException and
    makes nothing; once the namespace exists on the cluster, the identical request succeeds.

    Reference: https://docs.aws.amazon.com/emr/latest/EMR-on-EKS-DevelopmentGuide/virtual-cluster.html
    """
    ec2 = ctx.client("ec2")
    eks = ctx.client("eks")
    emrc = ctx.client("emr-containers")
    iam = ctx.client("iam")

    subnets = ec2.describe_subnets(SubnetIds=list(ctx.network().subnet_ids))["Subnets"]
    zones = {}
    for subnet in sorted(subnets, key=lambda s: s["AvailabilityZone"]):
        zones.setdefault(subnet["AvailabilityZone"], subnet["SubnetId"])
    subnet_ids = list(zones.values())[:3]
    assert len(subnet_ids) >= 2, f"the network spans fewer than two zones: {sorted(zones)!r}"

    role_name = ctx.unique_name("sim2real-xsvc-emrc-ns-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "eks.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:iam::{re.escape(ctx.account)}:role/{re.escape(role_name)}", role_arn
    ), f"CreateRole returned {role_arn!r}, not role {role_name!r} of this account"
    policy = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=policy)
    ctx.on_cleanup(
        _teardown(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=policy), "NoSuchEntity")
    )

    cluster_name = ctx.unique_name("sim2real-xsvc-emrc-nseks-")
    pause = 2.0
    for attempt in range(10):
        try:
            eks.create_cluster(
                name=cluster_name,
                roleArn=role_arn,
                resourcesVpcConfig={
                    "subnetIds": subnet_ids,
                    "endpointPublicAccess": True,
                    "endpointPrivateAccess": False,
                },
                accessConfig={
                    "authenticationMode": "API_AND_CONFIG_MAP",
                    "bootstrapClusterCreatorAdminPermissions": True,
                },
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # EKS refuses a cluster role it cannot assume yet.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    ctx.on_cleanup(lambda n=cluster_name: _delete_cluster(eks, n))
    cluster = _until(
        lambda: eks.describe_cluster(name=cluster_name)["cluster"],
        lambda c: c["status"] != "CREATING",
        _cap(ctx, CLUSTER_ACTIVE_TIMEOUT_S),
        f"EKS cluster {cluster_name}",
    )
    assert cluster["status"] == "ACTIVE", f"EKS cluster went {cluster['status']!r}"

    control_name = ctx.unique_name("sim2real-xsvc-emrc-ctl-")
    _admit(ctx, emrc, control_name, cluster_name, CONTROL_NAMESPACE)

    absent = ctx.unique_name("sim2real-ns-").lower()
    api = (
        ctx.endpoint_url(cluster["endpoint"]),
        base64.b64decode(cluster["certificateAuthority"]["data"]).decode(),
        cluster_name,
    )
    status, _ = _kube(ctx, api, "GET", f"/api/v1/namespaces/{CONTROL_NAMESPACE}")
    assert status == 200, f"the control namespace read answered {status!r}"

    refused_name = ctx.unique_name("sim2real-xsvc-emrc-ref-")

    def create_refused():
        answer = emrc.create_virtual_cluster(
            name=refused_name,
            clientToken=refused_name,
            containerProvider=_provider(cluster_name, absent),
            tags={"sim2real": CHECK},
        )
        # Reached only when the request is wrongly accepted: delete what it made.
        ctx.on_cleanup(lambda v=answer["id"]: _drop_vc(emrc, v))
        assert RESOURCE_ID.fullmatch(answer["id"]), f"CreateVirtualCluster returned id {answer['id']!r}"
        return answer

    got = _refusal(create_refused)
    assert got == (
        "ValidationException",
        f"Required resource {absent} not found on the cluster. This could be due EMR on EKS not"
        " having access to this specific namespace in the cluster. Make sure the namespace is set"
        " up properly: https://docs.aws.amazon.com/emr/latest/EMR-on-EKS-DevelopmentGuide/"
        "setting-up-cluster-access.html. ",
    ), f"CreateVirtualCluster for an absent namespace answered {got!r}"

    live = _until(
        lambda: _live_vcs(emrc, cluster_name),
        lambda found: control_name in found,
        VC_SETTLE_TIMEOUT_S,
        "the control virtual cluster in ListVirtualClusters",
    )
    assert refused_name not in live and absent not in live.values(), (
        f"the refused request left a virtual cluster behind: {live!r}"
    )

    status, made = _kube(
        ctx,
        api,
        "POST",
        "/api/v1/namespaces",
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": absent}},
    )
    assert status == 201 and made["metadata"]["name"] == absent, (
        f"creating namespace on the cluster answered {status!r}: {made!r}"
    )

    restored_id = _admit(ctx, emrc, refused_name, cluster_name, absent)
    described = emrc.describe_virtual_cluster(id=restored_id)["virtualCluster"]
    assert (described["name"], described["state"]) == (refused_name, "RUNNING"), (
        f"the restored virtual cluster reads {described['name']!r} in {described['state']!r}"
    )
    namespace = described["containerProvider"]["info"]["eksInfo"]["namespace"]
    assert namespace == absent, f"the restored virtual cluster is bound to {namespace!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

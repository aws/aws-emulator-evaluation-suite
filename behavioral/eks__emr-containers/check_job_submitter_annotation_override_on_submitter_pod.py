"""job-submitter-annotation-override-on-submitter-pod."""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "job-submitter-annotation-override-on-submitter-pod"
GROUP = "job-submitter"
SERVICES = ["eks", "emr-containers", "iam"]

EKS_ACTIVE_S = 1200
EKS_GONE_S = 900
REGISTER_S = 480
POD_SEEN_S = 300
JOB_ENDED_S = 300
VC_TERMINATED_S = 300
NAMESPACE = "default"
RELEASE = "emr-6.15.0-latest"
ID_PATTERN = r"[0-9a-z]{1,64}"
JOB_ID_LABEL = "emr-containers.amazonaws.com/job.id"


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "dp:native",
    "plane:data",
)
def run(ctx) -> None:
    """A jobsubmitter.annotation.<key> property under the emr-job-submitter classification of
    StartJobRun lands as that annotation on the job submitter pod EMR creates in the namespace.

    Reference: https://docs.aws.amazon.com/emr/latest/EMR-on-EKS-DevelopmentGuide/emr-eks-job-submitter.html
    """
    from fidelity_tests_runner import require_tools

    require_tools("kubectl")
    emrc = ctx.client("emr-containers")
    cluster = _node_less_cluster(ctx)
    role_arn = _execution_role(ctx, cluster)
    ca_path = _ca_file(ctx, cluster)

    vc_id = _register(ctx, emrc, cluster["name"])
    assert re.fullmatch(ID_PATTERN, vc_id), f"CreateVirtualCluster returned id {vc_id!r}"
    ctx.on_cleanup(lambda: _terminate(emrc, vc_id))

    ann_key = "sim2real.example.com/marker"
    ann_value = ctx.unique_name("ann-")
    label_key = "sim2real-plain"
    overrides = {
        "applicationConfiguration": [
            {
                "classification": "emr-job-submitter",
                "properties": {
                    f"jobsubmitter.annotation.{ann_key}": ann_value,
                    f"jobsubmitter.label.{label_key}": "lbl",
                },
            }
        ]
    }
    job_id = emrc.start_job_run(
        name=ctx.unique_name("sim2real-jr-"),
        virtualClusterId=vc_id,
        clientToken=ctx.unique_name("tok-"),
        executionRoleArn=role_arn,
        releaseLabel=RELEASE,
        jobDriver={
            "sparkSubmitJobDriver": {
                "entryPoint": "local:///usr/lib/spark/examples/jars/spark-examples.jar",
                "sparkSubmitParameters": "--class org.apache.spark.examples.SparkPi",
            }
        },
        configurationOverrides=overrides,
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _cancel(emrc, vc_id, job_id))
    assert isinstance(job_id, str) and re.fullmatch(ID_PATTERN, job_id), (
        f"StartJobRun returned id {job_id!r}"
    )

    stored = emrc.describe_job_run(id=job_id, virtualClusterId=vc_id)["jobRun"]
    classes = {
        c["classification"]: c.get("properties", {})
        for c in stored["configurationOverrides"]["applicationConfiguration"]
    }
    assert classes.get("emr-job-submitter", {}).get(f"jobsubmitter.annotation.{ann_key}") == ann_value, (
        f"DescribeJobRun returned applicationConfiguration {classes!r}"
    )

    pod = _submitter_pod(ctx, cluster, ca_path, job_id)
    annotations = pod["metadata"].get("annotations") or {}
    assert annotations.get(ann_key) == ann_value, (
        f"submitter pod {pod['metadata']['name']!r} carries annotations {annotations!r}"
    )
    assert label_key not in annotations, (
        f"a label override also appeared as an annotation: {annotations!r}"
    )
    labels = pod["metadata"].get("labels") or {}
    assert labels.get(label_key) == "lbl", (
        f"submitter pod carries labels {labels!r}"
    )


def _submitter_pod(ctx, cluster: dict, ca_path: str, job_id: str) -> dict:
    """The job submitter pod of this job run, read from the Kubernetes API once EMR creates it."""
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(POD_SEEN_S, left - 600))
    pause = 2.0
    last = ""
    while True:
        got = _kubectl(ctx, cluster, ca_path, "get", "pods", "-n", NAMESPACE, "-o", "json")
        if got.returncode == 0:
            items = json.loads(got.stdout)["items"]
            pods = [p for p in items if p["metadata"]["name"].startswith(job_id)]
            if pods:
                names = [p["metadata"]["name"] for p in pods]
                assert len(pods) == 1, f"job run has {len(pods)} pods: {names!r}"
                meta = pods[0]["metadata"]
                owners = [
                    (o.get("kind"), o.get("name"), o.get("controller"))
                    for o in meta.get("ownerReferences") or []
                ]
                assert owners == [("Job", job_id, True)], (
                    f"pod {meta['name']!r} is not the job submitter pod of the run's Kubernetes Job: "
                    f"owners {owners!r}"
                )
                labels = meta.get("labels") or {}
                assert labels.get(JOB_ID_LABEL) == job_id, (
                    f"submitter pod {meta['name']!r} carries labels {labels!r}"
                )
                return pods[0]
            last = f"{len(items)} pods, none of the job run"
        else:
            last = got.stderr[-300:]
        if time.monotonic() > deadline:
            raise AssertionError(f"no submitter pod for the job run within {POD_SEEN_S}s: {last}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _token(ctx, cluster_name: str) -> str:
    """A bearer token for the cluster: STS GetCallerIdentity presigned with the cluster name bound."""
    from botocore.auth import SigV4QueryAuth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    base = ctx.service_url(f"https://sts.{ctx.region}.amazonaws.com")
    signed = AWSRequest(
        method="GET",
        url=f"{base}/?Action=GetCallerIdentity&Version=2011-06-15",
        headers={"x-k8s-aws-id": cluster_name},
    )
    SigV4QueryAuth(creds, "sts", ctx.region, expires=60).add_auth(signed)
    return "k8s-aws-v1." + base64.urlsafe_b64encode(signed.url.encode()).decode().rstrip("=")


def _ca_file(ctx, cluster: dict) -> str:
    pem = base64.b64decode(cluster["certificateAuthority"]["data"])
    if isinstance(ctx.http_verify, str):
        with open(ctx.http_verify, "rb") as fh:
            pem = pem.rstrip(b"\n") + b"\n" + fh.read()
    fd, path = tempfile.mkstemp(prefix="sim2real-eksca-", suffix=".pem")
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    ctx.on_cleanup(lambda: os.remove(path))
    return path


def _kubectl(ctx, cluster: dict, ca_path: str, *args: str) -> subprocess.CompletedProcess:
    trust = ["--insecure-skip-tls-verify"] if ctx.http_verify is False else ["--certificate-authority", ca_path]
    cmd = [
        "kubectl",
        "--server",
        ctx.endpoint_url(cluster["endpoint"]),
        "--token",
        _token(ctx, cluster["name"]),
        *trust,
        *args,
    ]
    env = dict(ctx.subprocess_env(), KUBECONFIG=os.devnull)
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=90)


def _execution_role(ctx, cluster: dict) -> str:
    """A job execution role trusted, through the cluster's OIDC issuer, by EMR's service accounts."""
    iam = ctx.client("iam")
    issuer = cluster["identity"]["oidc"]["issuer"].removeprefix("https://")
    provider = iam.create_open_id_connect_provider(
        Url=f"https://{issuer}",
        ClientIDList=["sts.amazonaws.com"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["OpenIDConnectProviderArn"]
    ctx.on_cleanup(
        _gone_ok(
            lambda: iam.delete_open_id_connect_provider(OpenIDConnectProviderArn=provider),
            "NoSuchEntity",
        )
    )
    name = ctx.unique_name("sim2real-jsub-exec-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Federated": provider},
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringLike": {
                        f"{issuer}:sub": f"system:serviceaccount:{NAMESPACE}:emr-containers-sa-*"
                    }
                },
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _register(ctx, emrc, cluster: str) -> str:
    """CreateVirtualCluster, retried only while EMR is still gaining access to a new EKS cluster."""
    not_ready = (
        "is not reachable as its connection is currently being updated",
        f"Required resource {NAMESPACE} not found on the cluster.",
    )
    request = {
        "name": ctx.unique_name("sim2real-vc-"),
        "clientToken": ctx.unique_name("tok-"),
        "containerProvider": {
            "type": "EKS",
            "id": cluster,
            "info": {"eksInfo": {"namespace": NAMESPACE}},
        },
        "tags": {"sim2real": CHECK},
    }
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(REGISTER_S, left - 600))
    pause = 2.0
    while True:
        try:
            return emrc.create_virtual_cluster(**request)["id"]
        except ClientError as err:
            message = err.response["Error"].get("Message", "")
            if not any(m in message for m in not_ready) or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _cancel(emrc, vc_id: str, job_id: str) -> None:
    """Cancel the job run unless it already ended, then wait for a terminal state."""
    state = emrc.describe_job_run(id=job_id, virtualClusterId=vc_id)["jobRun"]["state"]
    if state not in ("COMPLETED", "FAILED", "CANCELLED", "CANCEL_PENDING"):
        emrc.cancel_job_run(id=job_id, virtualClusterId=vc_id)
    deadline = time.monotonic() + JOB_ENDED_S
    pause = 2.0
    while state not in ("COMPLETED", "FAILED", "CANCELLED"):
        if time.monotonic() > deadline:
            raise AssertionError(f"job run still {state!r} after {JOB_ENDED_S}s")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
        state = emrc.describe_job_run(id=job_id, virtualClusterId=vc_id)["jobRun"]["state"]


def _terminate(emrc, vc_id: str) -> None:
    """Delete a virtual cluster and wait until it reads TERMINATED; an ARRESTED one is deleted again."""
    state = emrc.describe_virtual_cluster(id=vc_id)["virtualCluster"]["state"]
    if state == "TERMINATED":
        return
    if state != "TERMINATING":
        emrc.delete_virtual_cluster(id=vc_id)
    deadline = time.monotonic() + VC_TERMINATED_S
    pause = 2.0
    redeletes = 0
    while True:
        state = emrc.describe_virtual_cluster(id=vc_id)["virtualCluster"]["state"]
        if state == "TERMINATED":
            return
        if state == "ARRESTED" and redeletes < 3:
            redeletes += 1
            emrc.delete_virtual_cluster(id=vc_id)
        if time.monotonic() > deadline:
            raise AssertionError(f"virtual cluster still {state!r} after {VC_TERMINATED_S}s")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _node_less_cluster(ctx) -> dict:
    """An EKS cluster with no nodes in the run's network, returned once ACTIVE."""
    iam = ctx.client("iam")
    eks = ctx.client("eks")
    net = ctx.network()
    subnets = [net.subnets[az] for az in net.availability_zones][:3]
    assert len(subnets) >= 2, f"the network spans fewer than two zones: {net.availability_zones!r}"

    role_name = ctx.unique_name("sim2real-jsub-eks-")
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

    name = ctx.unique_name("sim2real-jsub-")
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
                accessConfig={
                    "authenticationMode": "API_AND_CONFIG_MAP",
                    "bootstrapClusterCreatorAdminPermissions": True,
                },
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
        cluster = eks.describe_cluster(name=name)["cluster"]
        if cluster["status"] == "ACTIVE":
            return cluster
        assert cluster["status"] == "CREATING", f"EKS cluster went {cluster['status']!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"EKS cluster still CREATING after {EKS_ACTIVE_S}s")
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

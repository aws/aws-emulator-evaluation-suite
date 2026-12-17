"""submit-job-eks-properties-override-merges-into-job-definition."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "submit-job-eks-properties-override-merges-into-job-definition"
GROUP = "job-overrides"
SERVICES = ["batch", "eks"]

_CLUSTER_UP_S = 1500.0
_CLUSTER_GONE_S = 900.0
_CE_SETTLE_S = 600.0
# Zone ids where EKS does not place a control plane.
_NO_EKS_ZONE_IDS = frozenset({"use1-az3", "usw1-az2", "usw2-az4", "cac1-az3", "cac1-az4"})
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_TAG = {"sim2real": "batch-eks-job-override"}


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


def _describe_queue(batch, name: str) -> dict | None:
    queues = batch.describe_job_queues(jobQueues=[name])["jobQueues"]
    live = [q for q in queues if q.get("status") != "DELETED"]
    return live[0] if live else None


def _drop_queue(batch, name: str) -> None:
    queue = _until(
        lambda: _describe_queue(batch, name),
        lambda q: q is None or q["status"] in ("VALID", "INVALID"),
        budget_s=_CE_SETTLE_S,
        what=f"job queue {name} settled before delete",
    )
    if queue is None:
        return
    if queue["state"] != "DISABLED":
        batch.update_job_queue(jobQueue=name, state="DISABLED")
        _until(
            lambda: _describe_queue(batch, name),
            lambda q: q is None or (q["state"] == "DISABLED" and q["status"] in ("VALID", "INVALID")),
            budget_s=_CE_SETTLE_S,
            what=f"job queue {name} disabled",
        )
    batch.delete_job_queue(jobQueue=name)
    _until(
        lambda: _describe_queue(batch, name),
        lambda q: q is None,
        budget_s=_CE_SETTLE_S,
        what=f"job queue {name} deleted",
    )


def _end_job(batch, job_id: str) -> None:
    batch.terminate_job(jobId=job_id, reason="sim2real teardown")
    _until(
        lambda: batch.describe_jobs(jobs=[job_id])["jobs"],
        lambda jobs: not jobs or jobs[0]["status"] in ("SUCCEEDED", "FAILED"),
        budget_s=_CE_SETTLE_S,
        what=f"job {job_id} terminal",
    )


_POD = {
    "containers": [
        {
            "name": "main",
            "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
            "command": ["sleep"],
            "args": ["5"],
            "env": [{"name": "STAGE", "value": "definition"}],
            "resources": {"limits": {"cpu": "1", "memory": "1024Mi"}},
        }
    ],
    "metadata": {"labels": {"origin": "definition", "team": "sim2real"}},
}


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "plane:control",
)
def run(ctx) -> None:
    """A SubmitJob eksPropertiesOverride replaces the named container's command, args and env and the
    pod labels it sets in the job Batch records, while every field it omits keeps the definition's value.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_EksPropertiesOverride.html
    """
    batch = ctx.client("batch")
    profile_arn = _node_profile(ctx)
    cluster = _cluster(ctx, "API")

    ce_name = ctx.unique_name("sim2real-xsvc-bej-ce-")[:128]
    request = _ce_request(ce_name, cluster, profile_arn, "ENABLED")
    for attempt in range(8):
        try:
            created = batch.create_compute_environment(**request)
            break
        except ClientError as exc:
            # The Batch service-linked role a first compute environment creates is refused as an
            # access-entry principal until IAM propagates it.
            err = exc.response["Error"]
            if err["Code"] != "ClientException" or "principalArn is invalid" not in err["Message"]:
                raise
            if attempt == 7:
                raise
            time.sleep(min(5.0 * 2**attempt, 30.0))
    ctx.on_cleanup(lambda: _drop_ce(batch, ce_name))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:batch:{ctx.region}:{ctx.account}:compute-environment/{re.escape(ce_name)}",
        created["computeEnvironmentArn"],
    ), "create_compute_environment returned an arn of an unexpected shape"
    env = _until(
        lambda: _describe_ce(batch, ce_name),
        lambda e: e is not None and e["status"] in ("VALID", "INVALID"),
        budget_s=_cap(ctx, _CE_SETTLE_S),
        what=f"compute environment {ce_name} settled",
    )
    assert env["status"] == "VALID", f"compute environment settled {env['status']!r}: {env.get('statusReason')!r}"

    # A disabled compute environment places no job, so nothing scales out.
    batch.update_compute_environment(computeEnvironment=ce_name, state="DISABLED")
    _until(
        lambda: _describe_ce(batch, ce_name),
        lambda e: e["state"] == "DISABLED" and e["status"] in ("VALID", "INVALID"),
        budget_s=_cap(ctx, _CE_SETTLE_S),
        what=f"compute environment {ce_name} disabled",
    )

    queue_name = ctx.unique_name("sim2real-xsvc-bej-q-")[:128]
    batch.create_job_queue(
        jobQueueName=queue_name,
        state="ENABLED",
        priority=1,
        computeEnvironmentOrder=[{"order": 1, "computeEnvironment": created["computeEnvironmentArn"]}],
        tags=dict(_TAG),
    )
    ctx.on_cleanup(lambda: _drop_queue(batch, queue_name))
    _until(
        lambda: _describe_queue(batch, queue_name),
        lambda q: q is not None and q["status"] == "VALID",
        budget_s=_cap(ctx, _CE_SETTLE_S),
        what=f"job queue {queue_name} VALID",
    )

    def_name = ctx.unique_name("sim2real-xsvc-bej-def-")[:128]
    jd = batch.register_job_definition(
        jobDefinitionName=def_name, type="container", eksProperties={"podProperties": _POD},
        tags=dict(_TAG),
    )
    ctx.on_cleanup(
        lambda: batch.deregister_job_definition(jobDefinition=jd["jobDefinitionArn"])
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:batch:{ctx.region}:{ctx.account}:job-definition/{re.escape(def_name)}:\d+",
        jd["jobDefinitionArn"],
    ), "register_job_definition returned an arn of an unexpected shape"

    override = {
        "podProperties": {
            "containers": [
                {
                    "name": "main",
                    "command": ["echo"],
                    "args": ["overridden"],
                    "env": [{"name": "STAGE", "value": "override"}],
                }
            ],
            "metadata": {"labels": {"origin": "override"}},
        }
    }
    job = batch.submit_job(
        jobName="sim2real-override",
        jobQueue=queue_name,
        jobDefinition=jd["jobDefinitionArn"],
        eksPropertiesOverride=override,
    )
    ctx.on_cleanup(lambda: _end_job(batch, job["jobId"]))
    assert re.fullmatch(_UUID, job["jobId"]), "submit_job returned a job id that is not a UUID"
    detail = batch.describe_jobs(jobs=[job["jobId"]])["jobs"][0]
    pod = detail["eksProperties"]["podProperties"]
    assert [c["name"] for c in pod["containers"]] == ["main"], f"job containers {pod['containers']!r}"
    main = pod["containers"][0]
    assert main["command"] == ["echo"] and main["args"] == ["overridden"], (
        f"the job kept command {main['command']!r} args {main['args']!r}, not the override's"
    )
    assert main["env"] == [{"name": "STAGE", "value": "override"}], f"job env {main['env']!r}"
    assert main["image"] == _POD["containers"][0]["image"], f"job image {main['image']!r}"
    assert main["resources"] == _POD["containers"][0]["resources"], (
        f"job resources {main['resources']!r}, expected the definition's"
    )
    assert pod["metadata"]["labels"] == {"origin": "override", "team": "sim2real"}, (
        f"job labels {pod['metadata']['labels']!r}: the override's key must win, the rest stay"
    )

    stored = batch.describe_job_definitions(jobDefinitions=[jd["jobDefinitionArn"]])["jobDefinitions"]
    kept = stored[0]["eksProperties"]["podProperties"]
    assert kept["containers"][0]["command"] == ["sleep"], (
        f"the job definition changed to command {kept['containers'][0]['command']!r}"
    )
    assert kept["metadata"]["labels"] == _POD["metadata"]["labels"], (
        f"the job definition labels changed to {kept['metadata']['labels']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

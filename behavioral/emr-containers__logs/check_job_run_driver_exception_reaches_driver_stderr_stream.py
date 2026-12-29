"""job-run-driver-exception-reaches-driver-stderr-stream."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "job-run-driver-exception-reaches-driver-stderr-stream"
GROUP = "monitoring-configuration"
SERVICES = ["emr-containers", "logs"]

RELEASE_LABEL = "emr-6.15.0-latest"
STREAM_PREFIX = "failing"
THROWN = "java.lang.NumberFormatException"
NOT_A_COUNT = "not-a-slice-count"
TERMINAL = ("COMPLETED", "FAILED", "CANCELLED")
OWN_TAG = {"sim2real": CHECK}


def _ignoring(codes: tuple[str, ...], call) -> None:
    """Run a teardown call; an error code in ``codes`` means the resource is already gone."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _wait_s(ctx, wanted: float) -> float:
    """``wanted`` seconds, cut to leave the run's cleanup two minutes of its budget."""
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _poll(read, accept, budget_s: float, label: str):
    """Repeat ``read`` until ``accept`` holds for its value; fail naming the last value."""
    stop = time.monotonic() + budget_s
    while True:
        seen = read()
        if accept(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"{label} never reached the expected state; last seen {seen!r}")
        time.sleep(2)


def _delete_and_await_absence(delete, describe, budget_s: float, label: str) -> None:
    """Delete, then describe until ResourceNotFoundException proves the resource gone."""
    _ignoring(("ResourceNotFoundException",), delete)
    stop = time.monotonic() + budget_s
    while time.monotonic() < stop:
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"{label} still described after {budget_s:.0f} s of deletion")


def _role(ctx, iam, prefix: str, trust_statement: dict) -> tuple[str, str]:
    name = ctx.unique_name(prefix)
    document = {"Version": "2012-10-17", "Statement": [trust_statement]}
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(document),
        Tags=[{"Key": k, "Value": v} for k, v in OWN_TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _ignoring(("NoSuchEntity",), lambda: iam.delete_role(RoleName=name)))
    return name, arn


def _attach(ctx, iam, role_name: str, managed_name: str) -> None:
    arn = f"arn:aws:iam::aws:policy/{managed_name}"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=arn)
    ctx.on_cleanup(
        lambda: _ignoring(
            ("NoSuchEntity",), lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=arn)
        )
    )


def _start_eks(ctx, eks, name: str, role_arn: str, subnets: list[str]) -> None:
    """CreateCluster, repeated on InvalidParameterException while the new role reaches EKS."""
    stop = time.monotonic() + 90
    while True:
        try:
            eks.create_cluster(
                name=name,
                roleArn=role_arn,
                resourcesVpcConfig={
                    "subnetIds": subnets,
                    "endpointPublicAccess": True,
                    "endpointPrivateAccess": False,
                },
                accessConfig={"authenticationMode": "API_AND_CONFIG_MAP"},
                tags=OWN_TAG,
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException":
                raise
            if time.monotonic() >= stop:
                raise
            time.sleep(2)


def _register_virtual_cluster(ctx, emrc, cluster: str, namespace: str) -> str:
    """CreateVirtualCluster, repeated only on the messages EMR on EKS gives a cluster it is
    still being granted access to."""
    transient = (
        "is not reachable as its connection is currently being updated",
        f"Required resource {namespace} not found on the cluster.",
        f"Unauthorized to perform read namespace on {namespace}",
    )
    stop = time.monotonic() + _wait_s(ctx, 420)
    while True:
        try:
            return emrc.create_virtual_cluster(
                name=ctx.unique_name("sim2real-xsvc-vc-"),
                clientToken=ctx.unique_name("vc-tok-"),
                containerProvider={
                    "type": "EKS",
                    "id": cluster,
                    "info": {"eksInfo": {"namespace": namespace}},
                },
                tags=OWN_TAG,
            )["id"]
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if not any(t in message for t in transient) or time.monotonic() >= stop:
                raise
            time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "dp:api",
    "plane:data",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "depends:aws-managed-policy:AmazonEKSWorkerNodePolicy",
    "depends:aws-managed-policy:AmazonEC2ContainerRegistryReadOnly",
    "depends:aws-managed-policy:AmazonEKS_CNI_Policy",
)
def run(ctx) -> None:
    """A job run whose Spark driver throws ends FAILED with failureReason USER_ERROR, and the
    exception it threw is delivered to the driver's stderr stream under
    <prefix>/<virtual cluster>/jobs/<run>/containers/ in the run's CloudWatch Logs group.

    Reference: https://docs.aws.amazon.com/emr/latest/EMR-on-EKS-DevelopmentGuide/emr-eks-jobs-cloudwatch.html
    """
    emrc = ctx.client("emr-containers")
    eks = ctx.client("eks")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    namespace = "default"

    subnets = list(ctx.network().subnet_ids)[:3]
    assert len(subnets) >= 2, f"EKS needs subnets in two zones; the network offers {subnets!r}"

    group_name = ctx.unique_name("/sim2real-xsvc/emrc-failing-")
    logs.create_log_group(logGroupName=group_name, tags=OWN_TAG)
    ctx.on_cleanup(
        lambda: _ignoring(
            ("ResourceNotFoundException",), lambda: logs.delete_log_group(logGroupName=group_name)
        )
    )

    control_name, control_arn = _role(
        ctx,
        iam,
        "sim2real-xsvc-eksc-",
        {
            "Effect": "Allow",
            "Principal": {"Service": "eks.amazonaws.com"},
            "Action": "sts:AssumeRole",
        },
    )
    _attach(ctx, iam, control_name, "AmazonEKSClusterPolicy")
    node_name, node_arn = _role(
        ctx,
        iam,
        "sim2real-xsvc-eksn-",
        {
            "Effect": "Allow",
            "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        },
    )
    for managed in (
        "AmazonEKSWorkerNodePolicy",
        "AmazonEC2ContainerRegistryReadOnly",
        "AmazonEKS_CNI_Policy",
    ):
        _attach(ctx, iam, node_name, managed)

    cluster = ctx.unique_name("sim2real-xsvc-emrf-")
    _start_eks(ctx, eks, cluster, control_arn, subnets)
    ctx.on_cleanup(
        lambda: _delete_and_await_absence(
            lambda: eks.delete_cluster(name=cluster),
            lambda: eks.describe_cluster(name=cluster),
            900,
            "EKS cluster",
        )
    )
    active = _poll(
        lambda: eks.describe_cluster(name=cluster)["cluster"],
        lambda c: c["status"] != "CREATING",
        _wait_s(ctx, 1200),
        "EKS cluster",
    )
    assert active["status"] == "ACTIVE", f"EKS cluster settled at {active['status']!r}"

    nodegroup = ctx.unique_name("sim2real-xsvc-ngf-")
    eks.create_nodegroup(
        clusterName=cluster,
        nodegroupName=nodegroup,
        nodeRole=node_arn,
        subnets=subnets,
        instanceTypes=["m5.xlarge"],
        scalingConfig={"minSize": 1, "maxSize": 1, "desiredSize": 1},
        tags=OWN_TAG,
    )
    ctx.on_cleanup(
        lambda: _delete_and_await_absence(
            lambda: eks.delete_nodegroup(clusterName=cluster, nodegroupName=nodegroup),
            lambda: eks.describe_nodegroup(clusterName=cluster, nodegroupName=nodegroup),
            900,
            "EKS node group",
        )
    )

    issuer = active["identity"]["oidc"]["issuer"].removeprefix("https://")
    oidc_arn = iam.create_open_id_connect_provider(
        Url=f"https://{issuer}",
        ClientIDList=["sts.amazonaws.com"],
        Tags=[{"Key": k, "Value": v} for k, v in OWN_TAG.items()],
    )["OpenIDConnectProviderArn"]
    ctx.on_cleanup(
        lambda: _ignoring(
            ("NoSuchEntity",),
            lambda: iam.delete_open_id_connect_provider(OpenIDConnectProviderArn=oidc_arn),
        )
    )

    listed = logs.describe_log_groups(logGroupNamePrefix=group_name)["logGroups"]
    mine = [g for g in listed if g["logGroupName"] == group_name]
    assert len(mine) == 1, f"the created log group lists {len(mine)} time(s)"
    log_group_arn = mine[0].get("logGroupArn") or mine[0]["arn"].removesuffix(":*")

    job_role_name, job_role_arn = _role(
        ctx,
        iam,
        "sim2real-xsvc-emrj-",
        {
            "Effect": "Allow",
            "Principal": {"Federated": oidc_arn},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringLike": {
                    f"{issuer}:sub": f"system:serviceaccount:{namespace}:emr-containers-sa-*"
                }
            },
        },
    )
    job_permissions = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogStream",
                    "logs:DescribeLogGroups",
                    "logs:DescribeLogStreams",
                ],
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Action": "logs:PutLogEvents",
                "Resource": f"{log_group_arn}:log-stream:{STREAM_PREFIX}/*",
            },
        ],
    }
    iam.put_role_policy(
        RoleName=job_role_name, PolicyName="run-logs", PolicyDocument=json.dumps(job_permissions)
    )
    ctx.on_cleanup(
        lambda: _ignoring(
            ("NoSuchEntity",),
            lambda: iam.delete_role_policy(RoleName=job_role_name, PolicyName="run-logs"),
        )
    )

    vc_id = _register_virtual_cluster(ctx, emrc, cluster, namespace)
    ctx.on_cleanup(
        lambda: _ignoring(
            ("ResourceNotFoundException",), lambda: emrc.delete_virtual_cluster(id=vc_id)
        )
    )

    nodes = _poll(
        lambda: eks.describe_nodegroup(clusterName=cluster, nodegroupName=nodegroup)["nodegroup"],
        lambda n: n["status"] != "CREATING",
        _wait_s(ctx, 900),
        "EKS node group",
    )
    assert nodes["status"] == "ACTIVE", f"EKS node group settled at {nodes['status']!r}"

    run_id = emrc.start_job_run(
        name=ctx.unique_name("sim2real-xsvc-throw-"),
        virtualClusterId=vc_id,
        clientToken=ctx.unique_name("run-tok-"),
        executionRoleArn=job_role_arn,
        releaseLabel=RELEASE_LABEL,
        jobDriver={
            "sparkSubmitJobDriver": {
                "entryPoint": "local:///usr/lib/spark/examples/jars/spark-examples.jar",
                # SparkPi parses its first argument as an integer slice count.
                "entryPointArguments": [NOT_A_COUNT],
                "sparkSubmitParameters": (
                    "--class org.apache.spark.examples.SparkPi"
                    " --conf spark.executor.instances=1 --conf spark.executor.cores=1"
                    " --conf spark.executor.memory=1G --conf spark.driver.memory=1G"
                ),
            }
        },
        configurationOverrides={
            "monitoringConfiguration": {
                "cloudWatchMonitoringConfiguration": {
                    "logGroupName": group_name,
                    "logStreamNamePrefix": STREAM_PREFIX,
                }
            }
        },
        tags=OWN_TAG,
    )["id"]

    def describe_run() -> dict:
        return emrc.describe_job_run(id=run_id, virtualClusterId=vc_id)["jobRun"]

    def stop_run() -> None:
        if describe_run()["state"] in TERMINAL:
            return
        emrc.cancel_job_run(id=run_id, virtualClusterId=vc_id)
        _poll(describe_run, lambda jr: jr["state"] in TERMINAL, 300, "cancelled job run")

    ctx.on_cleanup(stop_run)

    final = _poll(
        describe_run, lambda jr: jr["state"] in TERMINAL, _wait_s(ctx, 900), "job run"
    )
    assert (final["state"], final.get("failureReason")) == ("FAILED", "USER_ERROR"), (
        f"the run whose driver throws ended {final['state']!r} with failureReason "
        f"{final.get('failureReason')!r}"
    )

    run_prefix = f"{STREAM_PREFIX}/{vc_id}/jobs/{run_id}/containers/"
    stderr_suffix = f"/spark-{run_id}-driver/stderr"

    def stderr_streams() -> list[str]:
        pages = logs.get_paginator("describe_log_streams").paginate(
            logGroupName=group_name, logStreamNamePrefix=run_prefix
        )
        names = [s["logStreamName"] for page in pages for s in page["logStreams"]]
        return [n for n in names if n.endswith(stderr_suffix)]

    streams = _poll(stderr_streams, bool, _wait_s(ctx, 300), "driver stderr stream")

    def thrown_events() -> list[str]:
        hits: list[str] = []
        for stream in streams:
            token = None
            while True:
                page = logs.get_log_events(
                    logGroupName=group_name,
                    logStreamName=stream,
                    startFromHead=True,
                    **({"nextToken": token} if token else {}),
                )
                hits += [e["message"] for e in page["events"] if THROWN in e["message"]]
                if not page["events"] or page.get("nextForwardToken") == token:
                    break
                token = page.get("nextForwardToken")
        return hits

    hits = _poll(thrown_events, bool, _wait_s(ctx, 300), "the thrown exception in driver stderr")
    assert any(NOT_A_COUNT in h for h in hits), (
        f"driver stderr names {THROWN} but not the rejected argument {NOT_A_COUNT!r}: {hits[:3]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

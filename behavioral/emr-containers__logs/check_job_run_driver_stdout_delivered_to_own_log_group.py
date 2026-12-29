"""job-run-driver-stdout-delivered-to-own-log-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "job-run-driver-stdout-delivered-to-own-log-group"
GROUP = "monitoring-configuration"
SERVICES = ["emr-containers", "logs"]

EKS_ACTIVE_TIMEOUT_S = 1200
EKS_DELETE_TIMEOUT_S = 900
NODES_ACTIVE_TIMEOUT_S = 900
NODES_DELETE_TIMEOUT_S = 900
VC_CONNECT_TIMEOUT_S = 420
JOB_TERMINAL_TIMEOUT_S = 900
LOG_ARRIVAL_TIMEOUT_S = 300
RELEASE_LABEL = "emr-6.15.0-latest"
STREAM_PREFIX = "sparkpi"
PI_LINE = "Pi is roughly "


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded(seconds: float, ctx, margin: float = 120.0) -> float:
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - margin))


def _until(read, done, seconds: float, what: str):
    """Read until ``done(value)``; raise naming the last value at the deadline."""
    deadline = time.monotonic() + seconds
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} at the deadline")
        time.sleep(2)
        value = read()
    return value


def _gone(delete, read, seconds: float, what: str) -> None:
    """Delete, then read until the resource answers ResourceNotFoundException."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + seconds
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was still present at the deadline")
        time.sleep(2)


def _line(message: str) -> str:
    """The container's output line: an event is a JSON record whose string field carries it."""
    try:
        record = json.loads(message)
    except ValueError:
        return message
    if not isinstance(record, dict):
        return message
    held = [v for v in record.values() if isinstance(v, str) and PI_LINE in v]
    assert len(held) == 1, f"log record {message!r} carries the result line {len(held)} times"
    return held[0]


def _service_role(ctx, iam, prefix: str, service: str, managed: list[str]) -> str:
    name = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in managed:
        policy_arn = f"arn:aws:iam::aws:policy/{policy}"
        iam.attach_role_policy(RoleName=name, PolicyArn=policy_arn)
        ctx.on_cleanup(
            _teardown(
                lambda p=policy_arn: iam.detach_role_policy(RoleName=name, PolicyArn=p),
                "NoSuchEntity",
            )
        )
    return arn


def _connect_virtual_cluster(emrc, ctx, **request) -> str:
    """CreateVirtualCluster, repeated while EMR on EKS is still gaining access to a new cluster."""
    namespace = request["containerProvider"]["info"]["eksInfo"]["namespace"]
    settling = (
        "is not reachable as its connection is currently being updated",
        f"Required resource {namespace} not found on the cluster.",
    )
    deadline = time.monotonic() + _bounded(VC_CONNECT_TIMEOUT_S, ctx)
    while True:
        try:
            return emrc.create_virtual_cluster(**request)["id"]
        except ClientError as exc:
            text = exc.response["Error"].get("Message", "")
            if not any(s in text for s in settling) or time.monotonic() > deadline:
                raise
            time.sleep(2)


def _delete_virtual_cluster(emrc, vc_id: str) -> None:
    try:
        emrc.delete_virtual_cluster(id=vc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise


def _cancel_run(emrc, vc_id: str, run_id: str) -> None:
    """Cancel a run that is not yet terminal; a terminal run needs nothing."""
    state = emrc.describe_job_run(id=run_id, virtualClusterId=vc_id)["jobRun"]["state"]
    if state in ("COMPLETED", "FAILED", "CANCELLED"):
        return
    emrc.cancel_job_run(id=run_id, virtualClusterId=vc_id)
    _until(
        lambda: emrc.describe_job_run(id=run_id, virtualClusterId=vc_id)["jobRun"]["state"],
        lambda s: s in ("COMPLETED", "FAILED", "CANCELLED"),
        300,
        "cancelled job run",
    )


@tags(
    "axis:happy-path",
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
    """A job run's cloudWatchMonitoringConfiguration sends the Spark driver's stdout to the named
    log group, under <prefix>/<virtual cluster>/jobs/<run>/containers/, holding the job's output;
    persistentAppUI, left out of the request, reads back ENABLED.

    Reference: https://docs.aws.amazon.com/emr/latest/EMR-on-EKS-DevelopmentGuide/emr-eks-jobs-cloudwatch.html
    Reference: https://docs.aws.amazon.com/emr/latest/EMR-on-EKS-DevelopmentGuide/emr-eks-job-submitter-container-defaults.html
    """
    emrc = ctx.client("emr-containers")
    eks = ctx.client("eks")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    namespace = "default"

    subnets = list(ctx.network().subnet_ids)[:3]
    assert len(subnets) >= 2, f"the network offers {len(subnets)} subnet(s); EKS needs two zones"

    group_name = ctx.unique_name("/sim2real-xsvc/emrc-jobs-")
    logs.create_log_group(logGroupName=group_name, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(
            lambda: logs.delete_log_group(logGroupName=group_name), "ResourceNotFoundException"
        )
    )

    control_role = _service_role(
        ctx, iam, "sim2real-xsvc-eksctl-", "eks.amazonaws.com", ["AmazonEKSClusterPolicy"]
    )
    node_role = _service_role(
        ctx,
        iam,
        "sim2real-xsvc-eksnode-",
        "ec2.amazonaws.com",
        ["AmazonEKSWorkerNodePolicy", "AmazonEC2ContainerRegistryReadOnly", "AmazonEKS_CNI_Policy"],
    )

    cluster = ctx.unique_name("sim2real-xsvc-emrc-")
    create_deadline = time.monotonic() + 90
    while True:
        try:
            eks.create_cluster(
                name=cluster,
                roleArn=control_role,
                resourcesVpcConfig={
                    "subnetIds": subnets,
                    "endpointPublicAccess": True,
                    "endpointPrivateAccess": False,
                },
                accessConfig={"authenticationMode": "API_AND_CONFIG_MAP"},
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # EKS refuses a role it cannot assume yet; a new role propagates within seconds.
            if exc.response["Error"]["Code"] != "InvalidParameterException":
                raise
            if time.monotonic() > create_deadline:
                raise
            time.sleep(2)
    ctx.on_cleanup(
        lambda: _gone(
            lambda: eks.delete_cluster(name=cluster),
            lambda: eks.describe_cluster(name=cluster),
            EKS_DELETE_TIMEOUT_S,
            "EKS cluster",
        )
    )
    described = _until(
        lambda: eks.describe_cluster(name=cluster)["cluster"],
        lambda c: c["status"] != "CREATING",
        _bounded(EKS_ACTIVE_TIMEOUT_S, ctx),
        "EKS cluster",
    )
    assert described["status"] == "ACTIVE", f"EKS cluster ended {described['status']!r}"

    nodegroup = ctx.unique_name("sim2real-xsvc-ng-")
    eks.create_nodegroup(
        clusterName=cluster,
        nodegroupName=nodegroup,
        nodeRole=node_role,
        subnets=subnets,
        instanceTypes=["m5.xlarge"],
        scalingConfig={"minSize": 2, "maxSize": 2, "desiredSize": 2},
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        lambda: _gone(
            lambda: eks.delete_nodegroup(clusterName=cluster, nodegroupName=nodegroup),
            lambda: eks.describe_nodegroup(clusterName=cluster, nodegroupName=nodegroup),
            NODES_DELETE_TIMEOUT_S,
            "EKS node group",
        )
    )

    issuer = described["identity"]["oidc"]["issuer"].removeprefix("https://")
    provider = iam.create_open_id_connect_provider(
        Url=f"https://{issuer}",
        ClientIDList=["sts.amazonaws.com"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["OpenIDConnectProviderArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_open_id_connect_provider(OpenIDConnectProviderArn=provider),
            "NoSuchEntity",
        )
    )

    pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=group_name)
    own = [g for page in pages for g in page["logGroups"] if g["logGroupName"] == group_name]
    assert len(own) == 1, f"expected the created log group to list once, got {len(own)}"
    group_arn = own[0].get("logGroupArn") or own[0]["arn"].removesuffix(":*")
    exec_name = ctx.unique_name("sim2real-xsvc-emrcexec-")
    exec_trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Federated": provider},
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringLike": {f"{issuer}:sub": f"system:serviceaccount:{namespace}:emr-containers-sa-*"}
                },
            }
        ],
    }
    exec_arn = iam.create_role(
        RoleName=exec_name,
        AssumeRolePolicyDocument=json.dumps(exec_trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=exec_name), "NoSuchEntity"))
    exec_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogStream", "logs:DescribeLogGroups", "logs:DescribeLogStreams"],
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Action": ["logs:PutLogEvents"],
                "Resource": f"{group_arn}:log-stream:{STREAM_PREFIX}/*",
            },
        ],
    }
    iam.put_role_policy(
        RoleName=exec_name, PolicyName="job-logs", PolicyDocument=json.dumps(exec_policy)
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=exec_name, PolicyName="job-logs"),
            "NoSuchEntity",
        )
    )

    vc_id = _connect_virtual_cluster(
        emrc,
        ctx,
        name=ctx.unique_name("sim2real-xsvc-vc-"),
        clientToken=ctx.unique_name("tok-"),
        containerProvider={
            "type": "EKS",
            "id": cluster,
            "info": {"eksInfo": {"namespace": namespace}},
        },
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _delete_virtual_cluster(emrc, vc_id))

    nodes = _until(
        lambda: eks.describe_nodegroup(clusterName=cluster, nodegroupName=nodegroup)["nodegroup"],
        lambda n: n["status"] != "CREATING",
        _bounded(NODES_ACTIVE_TIMEOUT_S, ctx),
        "EKS node group",
    )
    assert nodes["status"] == "ACTIVE", f"EKS node group ended {nodes['status']!r}"

    run_id = emrc.start_job_run(
        name=ctx.unique_name("sim2real-xsvc-pi-"),
        virtualClusterId=vc_id,
        clientToken=ctx.unique_name("tok-"),
        executionRoleArn=exec_arn,
        releaseLabel=RELEASE_LABEL,
        jobDriver={
            "sparkSubmitJobDriver": {
                "entryPoint": "local:///usr/lib/spark/examples/jars/spark-examples.jar",
                "entryPointArguments": ["10"],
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
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _cancel_run(emrc, vc_id, run_id))

    final = _until(
        lambda: emrc.describe_job_run(id=run_id, virtualClusterId=vc_id)["jobRun"],
        lambda jr: jr["state"] in ("COMPLETED", "FAILED", "CANCELLED"),
        _bounded(JOB_TERMINAL_TIMEOUT_S, ctx),
        "job run",
    )
    assert final["state"] == "COMPLETED", (
        f"job run ended {final['state']!r}: {final.get('stateDetails')!r} "
        f"{final.get('failureReason')!r}"
    )

    run_prefix = f"{STREAM_PREFIX}/{vc_id}/jobs/{run_id}/containers/"
    driver_suffix = f"/spark-{run_id}-driver/stdout"

    def driver_streams() -> list[str]:
        pages = logs.get_paginator("describe_log_streams").paginate(
            logGroupName=group_name, logStreamNamePrefix=run_prefix
        )
        names = [s["logStreamName"] for page in pages for s in page["logStreams"]]
        return [n for n in names if n.endswith(driver_suffix)]

    streams = _until(driver_streams, bool, _bounded(LOG_ARRIVAL_TIMEOUT_S, ctx), "driver stdout stream")

    def pi_lines() -> list[str]:
        found = []
        for stream in streams:
            events = logs.get_log_events(
                logGroupName=group_name, logStreamName=stream, startFromHead=True
            )["events"]
            found += [_line(e["message"]) for e in events if PI_LINE in e["message"]]
        return found

    lines = _until(pi_lines, bool, _bounded(LOG_ARRIVAL_TIMEOUT_S, ctx), "SparkPi result line")
    value = float(lines[0].split(PI_LINE, 1)[1].split()[0])
    assert 3.0 < value < 3.3, f"the driver's logged estimate {lines[0]!r} is not near pi"

    monitoring = final.get("configurationOverrides", {}).get("monitoringConfiguration", {})
    assert monitoring.get("cloudWatchMonitoringConfiguration") == {
        "logGroupName": group_name,
        "logStreamNamePrefix": STREAM_PREFIX,
    }, f"the run reads back monitoring configuration {monitoring!r}"
    assert monitoring.get("persistentAppUI") == "ENABLED", (
        f"persistentAppUI, omitted from the request, reads back {monitoring.get('persistentAppUI')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

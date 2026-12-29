"""job-submitter-classification-shapes-the-submitter-pod."""
from __future__ import annotations

import base64
import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.auth import SigV4QueryAuth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "job-submitter-classification-shapes-the-submitter-pod"
GROUP = "cross-service"
SERVICES = ["eks", "emr-containers"]

CLUSTER_ACTIVE_TIMEOUT_S = 1200
NODEGROUP_ACTIVE_TIMEOUT_S = 900
NODE_READY_TIMEOUT_S = 300
VC_ADMIT_TIMEOUT_S = 420
JOB_RUN_TIMEOUT_S = 900
CLUSTER_DELETE_TIMEOUT_S = 900
NODEGROUP_DELETE_TIMEOUT_S = 900
RELEASE_LABEL = "emr-6.15.0-latest"
NAMESPACE = "default"
NODE_TYPE = "m5.xlarge"
LOGGING_MEMORY = "300Mi"
LABEL_KEY = "sim2real-submitter-mark"
ZONE_LABEL = "topology.kubernetes.io/zone"
TYPE_LABEL = "node.kubernetes.io/instance-type"
TERMINAL_JOB_STATES = ("COMPLETED", "FAILED", "CANCELLED")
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


def _poll(read, done, *, budget_s, label):
    """Read until done(value); the pause backs off from 2 s so a ready answer returns at once."""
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


def _role(ctx, iam, name, trust, managed):
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    for policy in managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(
            _teardown(
                lambda n=name, p=policy: iam.detach_role_policy(RoleName=n, PolicyArn=p),
                "NoSuchEntity",
            )
        )
    return arn


def _service_trust(principal):
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
        ],
    }


def _delete_then_wait(delete, describe, budget_s, label):
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} was still present {budget_s}s after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _eks_token(ctx, cluster_name):
    """A bearer token for the cluster: a presigned STS GetCallerIdentity bound to its name."""
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    base = ctx.service_url(f"https://sts.{ctx.region}.amazonaws.com").rstrip("/")
    request = AWSRequest(
        method="GET",
        url=f"{base}/?Action=GetCallerIdentity&Version=2011-06-15",
        headers={"x-k8s-aws-id": cluster_name},
    )
    SigV4QueryAuth(creds, "sts", ctx.region, expires=60).add_auth(request)
    return "k8s-aws-v1." + base64.urlsafe_b64encode(request.url.encode()).decode().rstrip("=")


def _kube_get(ctx, api, path):
    """GET a Kubernetes API path as the cluster creator."""
    base, ca_pem, cluster_name = api
    req = urllib.request.Request(base.rstrip("/") + path, method="GET")
    req.add_header("Accept", "application/json")
    req.add_header("Authorization", "Bearer " + _eks_token(ctx, cluster_name))
    try:
        with urllib.request.urlopen(
            req, timeout=30, context=_ssl_context(ctx.http_verify, ca_pem)
        ) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")[:300]
        raise AssertionError(f"GET {path} answered HTTP {exc.code}: {body!r}") from exc


def _create_virtual_cluster(ctx, emrc, name, cluster_name):
    """CreateVirtualCluster, retried while EMR on EKS is still gaining access to a new cluster:
    it reports the cluster unreachable, then the namespace missing, until its access entry works."""
    waiting = (
        "is not reachable as its connection is currently being updated",
        f"Required resource {NAMESPACE} not found on the cluster.",
    )
    deadline = time.monotonic() + _cap(ctx, VC_ADMIT_TIMEOUT_S)
    pause = 2.0
    for _ in range(25):
        try:
            return emrc.create_virtual_cluster(
                name=name,
                clientToken=name,
                containerProvider={
                    "type": "EKS",
                    "id": cluster_name,
                    "info": {"eksInfo": {"namespace": NAMESPACE}},
                },
                tags={"sim2real": CHECK},
            )["id"]
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if not any(w in message for w in waiting) or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)
    raise AssertionError(f"CreateVirtualCluster on {cluster_name!r} was refused on every attempt")


def _delete_virtual_cluster(emrc, vc_id):
    try:
        emrc.delete_virtual_cluster(id=vc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _cancel_job(emrc, vc_id, job_id):
    state = emrc.describe_job_run(id=job_id, virtualClusterId=vc_id)["jobRun"]["state"]
    if state in TERMINAL_JOB_STATES:
        return
    emrc.cancel_job_run(id=job_id, virtualClusterId=vc_id)
    _poll(
        lambda: emrc.describe_job_run(id=job_id, virtualClusterId=vc_id)["jobRun"]["state"],
        lambda s: s in TERMINAL_JOB_STATES,
        budget_s=300,
        label=f"job run {job_id} after its cancel",
    )


def _submitter_pods(ctx, api):
    pods = _kube_get(ctx, api, f"/api/v1/namespaces/{NAMESPACE}/pods")["items"]
    return [
        p
        for p in pods
        if any(c["name"] == "job-runner" for c in p["spec"].get("containers", []))
    ]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """emr-job-submitter properties reach the job submitter pod: its labels, its zone and instance
    type node selectors (it runs on a node with both), and its logging container's memory request.

    Reference: https://docs.aws.amazon.com/emr/latest/EMR-on-EKS-DevelopmentGuide/emr-eks-job-submitter.html
    """
    ec2 = ctx.client("ec2")
    eks = ctx.client("eks")
    emrc = ctx.client("emr-containers")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    net = ctx.network()
    subnets = ec2.describe_subnets(SubnetIds=list(net.subnet_ids))["Subnets"]
    by_zone = {}
    for subnet in sorted(subnets, key=lambda s: s["AvailabilityZone"]):
        by_zone.setdefault(subnet["AvailabilityZone"], subnet["SubnetId"])
    subnet_ids = list(by_zone.values())[:3]
    assert len(subnet_ids) >= 2, f"the network spans fewer than two zones: {sorted(by_zone)!r}"

    cluster_role = _role(
        ctx,
        iam,
        ctx.unique_name("sim2real-xsvc-emrc-cl-"),
        _service_trust("eks.amazonaws.com"),
        ["arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"],
    )
    node_role = _role(
        ctx,
        iam,
        ctx.unique_name("sim2real-xsvc-emrc-nd-"),
        _service_trust("ec2.amazonaws.com"),
        [
            "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy",
            "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly",
            "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy",
        ],
    )
    partition = cluster_role.split(":")[1]

    log_group = ctx.unique_name("sim2real-xsvc-emrc-logs-")
    logs.create_log_group(logGroupName=log_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=log_group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )

    cluster_name = ctx.unique_name("sim2real-xsvc-emrc-eks-")
    pause = 2.0
    for attempt in range(10):
        try:
            eks.create_cluster(
                name=cluster_name,
                roleArn=cluster_role,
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
            # A role created moments ago is refused until EKS can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    ctx.on_cleanup(
        lambda n=cluster_name: _delete_then_wait(
            lambda: eks.delete_cluster(name=n),
            lambda: eks.describe_cluster(name=n),
            CLUSTER_DELETE_TIMEOUT_S,
            f"EKS cluster {n}",
        )
    )
    cluster = _poll(
        lambda: eks.describe_cluster(name=cluster_name)["cluster"],
        lambda c: c["status"] != "CREATING",
        budget_s=_cap(ctx, CLUSTER_ACTIVE_TIMEOUT_S),
        label=f"EKS cluster {cluster_name}",
    )
    assert cluster["status"] == "ACTIVE", f"EKS cluster went {cluster['status']!r}"

    nodegroup = ctx.unique_name("sim2real-xsvc-emrc-ng-")
    eks.create_nodegroup(
        clusterName=cluster_name,
        nodegroupName=nodegroup,
        nodeRole=node_role,
        subnets=subnet_ids,
        instanceTypes=[NODE_TYPE],
        capacityType="ON_DEMAND",
        scalingConfig={"minSize": 1, "maxSize": 1, "desiredSize": 1},
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        lambda c=cluster_name, g=nodegroup: _delete_then_wait(
            lambda: eks.delete_nodegroup(clusterName=c, nodegroupName=g),
            lambda: eks.describe_nodegroup(clusterName=c, nodegroupName=g),
            NODEGROUP_DELETE_TIMEOUT_S,
            f"EKS node group {g}",
        )
    )

    issuer = cluster["identity"]["oidc"]["issuer"]
    issuer_host = urllib.parse.urlsplit(issuer).netloc + urllib.parse.urlsplit(issuer).path
    provider_arn = iam.create_open_id_connect_provider(
        Url=issuer, ClientIDList=["sts.amazonaws.com"], Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["OpenIDConnectProviderArn"]
    ctx.on_cleanup(
        _teardown(
            lambda p=provider_arn: iam.delete_open_id_connect_provider(OpenIDConnectProviderArn=p),
            "NoSuchEntity",
        )
    )
    assert re.fullmatch(
        rf"arn:{re.escape(partition)}:iam::{re.escape(ctx.account)}:oidc-provider/{re.escape(issuer_host)}",
        provider_arn,
    ), f"CreateOpenIDConnectProvider returned {provider_arn!r}, not this account's provider for {issuer_host!r}"
    exec_name = ctx.unique_name("sim2real-xsvc-emrc-ex-")
    exec_arn = _role(
        ctx,
        iam,
        exec_name,
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Federated": provider_arn},
                    "Action": "sts:AssumeRoleWithWebIdentity",
                    "Condition": {
                        "StringLike": {
                            f"{issuer_host}:sub": f"system:serviceaccount:{NAMESPACE}:emr-containers-sa-*"
                        }
                    },
                }
            ],
        },
        [],
    )
    group_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{log_group}"
    iam.put_role_policy(
        RoleName=exec_name,
        PolicyName="job-logs",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
                        "Resource": [group_arn, f"{group_arn}:*"],
                    },
                    {
                        "Effect": "Allow",
                        "Action": "logs:DescribeLogGroups",
                        "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:*",
                    },
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=exec_name, PolicyName="job-logs"), "NoSuchEntity"
        )
    )

    ng = _poll(
        lambda: eks.describe_nodegroup(clusterName=cluster_name, nodegroupName=nodegroup)["nodegroup"],
        lambda g: g["status"] != "CREATING",
        budget_s=_cap(ctx, NODEGROUP_ACTIVE_TIMEOUT_S),
        label=f"EKS node group {nodegroup}",
    )
    assert ng["status"] == "ACTIVE", f"node group went {ng['status']!r}: {ng.get('health')!r}"

    ca_pem = base64.b64decode(cluster["certificateAuthority"]["data"]).decode()
    api = (ctx.endpoint_url(cluster["endpoint"]), ca_pem, cluster_name)

    def ready_nodes():
        nodes = _kube_get(ctx, api, "/api/v1/nodes")["items"]
        return [
            n
            for n in nodes
            if any(
                c["type"] == "Ready" and c["status"] == "True"
                for c in n["status"].get("conditions", [])
            )
        ]

    nodes = _poll(ready_nodes, bool, budget_s=_cap(ctx, NODE_READY_TIMEOUT_S), label="Ready nodes")
    node_labels = nodes[0]["metadata"]["labels"]
    zone = node_labels[ZONE_LABEL]
    assert zone in by_zone, f"the node's zone {zone!r} is none of the subnets' {sorted(by_zone)!r}"
    assert node_labels[TYPE_LABEL] == NODE_TYPE, (
        f"the node's instance type label is {node_labels[TYPE_LABEL]!r}, not {NODE_TYPE!r}"
    )

    vc_id = _create_virtual_cluster(ctx, emrc, ctx.unique_name("sim2real-xsvc-emrc-vc-"), cluster_name)
    ctx.on_cleanup(lambda v=vc_id: _delete_virtual_cluster(emrc, v))
    assert RESOURCE_ID.fullmatch(vc_id), f"CreateVirtualCluster returned id {vc_id!r}, not 1-64 of [0-9a-z]"

    mark = ctx.unique_name("m-").lower()
    job_id = emrc.start_job_run(
        name=ctx.unique_name("sim2real-xsvc-emrc-jr-"),
        virtualClusterId=vc_id,
        clientToken=ctx.unique_name("tok-"),
        executionRoleArn=exec_arn,
        releaseLabel=RELEASE_LABEL,
        jobDriver={
            "sparkSubmitJobDriver": {
                "entryPoint": "local:///usr/lib/spark/examples/jars/spark-examples.jar",
                "entryPointArguments": ["2"],
                "sparkSubmitParameters": (
                    "--class org.apache.spark.examples.SparkPi"
                    " --conf spark.executor.instances=1 --conf spark.executor.memory=1G"
                    " --conf spark.executor.cores=1 --conf spark.driver.memory=1G"
                    " --conf spark.driver.cores=1"
                ),
            }
        },
        configurationOverrides={
            "applicationConfiguration": [
                {
                    "classification": "emr-job-submitter",
                    "properties": {
                        f"jobsubmitter.label.{LABEL_KEY}": mark,
                        f"jobsubmitter.node.selector.{ZONE_LABEL}": zone,
                        f"jobsubmitter.node.selector.{TYPE_LABEL}": NODE_TYPE,
                        "jobsubmitter.logging.request.memory": LOGGING_MEMORY,
                    },
                }
            ],
            "monitoringConfiguration": {
                "persistentAppUI": "DISABLED",
                "cloudWatchMonitoringConfiguration": {
                    "logGroupName": log_group,
                    "logStreamNamePrefix": "sim2real",
                },
            },
        },
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda v=vc_id, j=job_id: _cancel_job(emrc, v, j))
    assert RESOURCE_ID.fullmatch(job_id), f"StartJobRun returned id {job_id!r}, not 1-64 of [0-9a-z]"

    def scheduled_submitter():
        state = emrc.describe_job_run(id=job_id, virtualClusterId=vc_id)["jobRun"]["state"]
        return state, [p for p in _submitter_pods(ctx, api) if p["spec"].get("nodeName")]

    state, pods = _poll(
        scheduled_submitter,
        lambda v: bool(v[1]) or v[0] in TERMINAL_JOB_STATES,
        budget_s=_cap(ctx, JOB_RUN_TIMEOUT_S),
        label=f"the job submitter pod of job run {job_id}",
    )
    assert len(pods) == 1, (
        f"expected one scheduled job submitter pod, found {len(pods)} with the job run {state!r}: "
        f"{[p['metadata']['name'] for p in pods]!r}"
    )
    pod = pods[0]
    labels = pod["metadata"].get("labels", {})
    assert labels.get(LABEL_KEY) == mark, (
        f"submitter pod label {LABEL_KEY!r} is {labels.get(LABEL_KEY)!r}, not the requested value"
    )
    selector = pod["spec"].get("nodeSelector", {})
    assert selector.get(ZONE_LABEL) == zone and selector.get(TYPE_LABEL) == NODE_TYPE, (
        f"submitter pod nodeSelector {selector!r} lacks {ZONE_LABEL}={zone!r} "
        f"and {TYPE_LABEL}={NODE_TYPE!r}"
    )
    containers = {c["name"]: c for c in pod["spec"]["containers"]}
    logging_memory = sorted(
        c.get("resources", {}).get("requests", {}).get("memory", "")
        for name, c in containers.items()
        if name != "job-runner"
    )
    assert logging_memory == [LOGGING_MEMORY], (
        f"containers {sorted(containers)!r} beside job-runner request memory {logging_memory!r}, "
        f"not one logging container requesting {LOGGING_MEMORY!r}"
    )

    placed = _kube_get(ctx, api, f"/api/v1/nodes/{pod['spec']['nodeName']}")["metadata"]["labels"]
    assert (placed.get(ZONE_LABEL), placed.get(TYPE_LABEL)) == (zone, NODE_TYPE), (
        f"the submitter pod runs on a node labelled {placed.get(ZONE_LABEL)!r}/"
        f"{placed.get(TYPE_LABEL)!r}, not {zone!r}/{NODE_TYPE!r}"
    )

    final = _poll(
        lambda: emrc.describe_job_run(id=job_id, virtualClusterId=vc_id)["jobRun"],
        lambda jr: jr["state"] in TERMINAL_JOB_STATES,
        budget_s=_cap(ctx, JOB_RUN_TIMEOUT_S),
        label=f"job run {job_id}",
    )
    assert final["state"] == "COMPLETED", (
        f"the job run ended {final['state']!r}: {final.get('stateDetails')!r} "
        f"{final.get('failureReason')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

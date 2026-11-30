"""job-run-driver-exception-fails-with-user-error."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "job-run-driver-exception-fails-with-user-error"
GROUP = "job-run-failure"
SERVICES = ["emr-containers"]

EKS_ACTIVE_DEADLINE_S = 1200
NODES_ACTIVE_DEADLINE_S = 900
VC_CONNECT_ATTEMPTS = 10
JOB_TERMINAL_DEADLINE_S = 900
TEARDOWN_DEADLINE_S = 900
RELEASE = "emr-6.15.0-latest"
SPARK_EXAMPLES = "local:///usr/lib/spark/examples/jars/spark-examples.jar"
SPARK_PARAMS = (
    "--class org.apache.spark.examples.SparkPi"
    " --conf spark.executor.instances=1 --conf spark.executor.cores=1"
    " --conf spark.driver.memory=1G --conf spark.executor.memory=1G"
)
JOB_TERMINAL = ("COMPLETED", "FAILED", "CANCELLED")
TAG = {"sim2real": CHECK}


_INLINE_DOCUMENTS = {
    "AmazonEC2ContainerRegistryReadOnly": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "ecr:GetAuthorizationToken",
                    "ecr:BatchCheckLayerAvailability",
                    "ecr:GetDownloadUrlForLayer",
                    "ecr:GetRepositoryPolicy",
                    "ecr:DescribeRepositories",
                    "ecr:ListImages",
                    "ecr:DescribeImages",
                    "ecr:BatchGetImage",
                    "ecr:GetLifecyclePolicy",
                    "ecr:GetLifecyclePolicyPreview",
                    "ecr:ListTagsForResource",
                    "ecr:DescribeImageScanFindings"
                ],
                "Resource": "*"
            }
        ]
    },
    "AmazonEKSClusterPolicy": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AmazonEKSClusterPolicy",
                "Effect": "Allow",
                "Action": [
                    "autoscaling:DescribeAutoScalingGroups",
                    "autoscaling:UpdateAutoScalingGroup",
                    "ec2:AttachVolume",
                    "ec2:AuthorizeSecurityGroupIngress",
                    "ec2:CreateRoute",
                    "ec2:CreateSecurityGroup",
                    "ec2:CreateTags",
                    "ec2:CreateVolume",
                    "ec2:DeleteRoute",
                    "ec2:DeleteSecurityGroup",
                    "ec2:DeleteVolume",
                    "ec2:DescribeInstances",
                    "ec2:DescribeRouteTables",
                    "ec2:DescribeSecurityGroups",
                    "ec2:DescribeSubnets",
                    "ec2:DescribeVolumes",
                    "ec2:DescribeVolumesModifications",
                    "ec2:DescribeVpcs",
                    "ec2:DescribeDhcpOptions",
                    "ec2:DescribeNetworkInterfaces",
                    "ec2:DescribeAvailabilityZones",
                    "ec2:DetachVolume",
                    "ec2:ModifyInstanceAttribute",
                    "ec2:ModifyVolume",
                    "ec2:RevokeSecurityGroupIngress",
                    "ec2:DescribeAccountAttributes",
                    "ec2:DescribeAddresses",
                    "ec2:DescribeInternetGateways",
                    "ec2:DescribeInstanceTopology",
                    "elasticloadbalancing:AddTags",
                    "elasticloadbalancing:ApplySecurityGroupsToLoadBalancer",
                    "elasticloadbalancing:AttachLoadBalancerToSubnets",
                    "elasticloadbalancing:ConfigureHealthCheck",
                    "elasticloadbalancing:CreateListener",
                    "elasticloadbalancing:CreateLoadBalancer",
                    "elasticloadbalancing:CreateLoadBalancerListeners",
                    "elasticloadbalancing:CreateLoadBalancerPolicy",
                    "elasticloadbalancing:CreateTargetGroup",
                    "elasticloadbalancing:DeleteListener",
                    "elasticloadbalancing:DeleteLoadBalancer",
                    "elasticloadbalancing:DeleteLoadBalancerListeners",
                    "elasticloadbalancing:DeleteTargetGroup",
                    "elasticloadbalancing:DeregisterInstancesFromLoadBalancer",
                    "elasticloadbalancing:DeregisterTargets",
                    "elasticloadbalancing:DescribeListeners",
                    "elasticloadbalancing:DescribeLoadBalancerAttributes",
                    "elasticloadbalancing:DescribeLoadBalancerPolicies",
                    "elasticloadbalancing:DescribeLoadBalancers",
                    "elasticloadbalancing:DescribeTargetGroupAttributes",
                    "elasticloadbalancing:DescribeTargetGroups",
                    "elasticloadbalancing:DescribeTargetHealth",
                    "elasticloadbalancing:DetachLoadBalancerFromSubnets",
                    "elasticloadbalancing:ModifyListener",
                    "elasticloadbalancing:ModifyLoadBalancerAttributes",
                    "elasticloadbalancing:ModifyTargetGroup",
                    "elasticloadbalancing:ModifyTargetGroupAttributes",
                    "elasticloadbalancing:RegisterInstancesWithLoadBalancer",
                    "elasticloadbalancing:RegisterTargets",
                    "elasticloadbalancing:SetLoadBalancerPoliciesForBackendServer",
                    "elasticloadbalancing:SetLoadBalancerPoliciesOfListener",
                    "kms:DescribeKey"
                ],
                "Resource": "*"
            },
            {
                "Sid": "AmazonEKSClusterPolicySLRCreate",
                "Effect": "Allow",
                "Action": "iam:CreateServiceLinkedRole",
                "Resource": "*",
                "Condition": {
                    "StringEquals": {
                        "iam:AWSServiceName": "elasticloadbalancing.amazonaws.com"
                    }
                }
            },
            {
                "Sid": "AmazonEKSClusterPolicyENIDelete",
                "Effect": "Allow",
                "Action": "ec2:DeleteNetworkInterface",
                "Resource": "*",
                "Condition": {
                    "StringEquals": {
                        "ec2:ResourceTag/eks:eni:owner": "amazon-vpc-cni"
                    }
                }
            }
        ]
    },
    "AmazonEKSWorkerNodePolicy": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "WorkerNodePermissions",
                "Effect": "Allow",
                "Action": [
                    "ec2:DescribeInstances",
                    "ec2:DescribeInstanceTypes",
                    "ec2:DescribeRouteTables",
                    "ec2:DescribeSecurityGroups",
                    "ec2:DescribeSubnets",
                    "ec2:DescribeVolumes",
                    "ec2:DescribeVolumesModifications",
                    "ec2:DescribeVpcs",
                    "eks:DescribeCluster",
                    "eks-auth:AssumeRoleForPodIdentity"
                ],
                "Resource": "*"
            }
        ]
    },
    "AmazonEKS_CNI_Policy": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AmazonEKSCNIPolicy",
                "Effect": "Allow",
                "Action": [
                    "ec2:AssignPrivateIpAddresses",
                    "ec2:AttachNetworkInterface",
                    "ec2:CreateNetworkInterface",
                    "ec2:DeleteNetworkInterface",
                    "ec2:DescribeInstances",
                    "ec2:DescribeTags",
                    "ec2:DescribeNetworkInterfaces",
                    "ec2:DescribeInstanceTypes",
                    "ec2:DescribeSubnets",
                    "ec2:DescribeSecurityGroups",
                    "ec2:DetachNetworkInterface",
                    "ec2:ModifyNetworkInterfaceAttribute",
                    "ec2:UnassignPrivateIpAddresses"
                ],
                "Resource": "*"
            },
            {
                "Sid": "AmazonEKSCNIPolicyENITag",
                "Effect": "Allow",
                "Action": [
                    "ec2:CreateTags"
                ],
                "Resource": [
                    "arn:aws:ec2:*:*:network-interface/*"
                ]
            }
        ]
    }
}


def _inline_document(ctx, name: str) -> str:
    """The statements of the AWS-managed policy `name`, as an inline policy document."""
    partition = "aws-cn" if ctx.region.startswith("cn-") else "aws-us-gov" if ctx.region.startswith("us-gov-") else "aws"
    return json.dumps(_INLINE_DOCUMENTS[name]).replace("arn:aws:", f"arn:{partition}:")


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A Spark job whose driver throws ends FAILED with failureReason USER_ERROR, and a
    ListJobRuns state filter returns it with that reason, while its twin given a valid
    argument on the same cluster ends COMPLETED with no failure reason."""
    emrc = ctx.client("emr-containers")
    eks_name, namespace, exec_role_arn = _eks_compute(ctx)

    vc_id = _start_virtual_cluster(ctx, emrc, eks_name, namespace)

    good_id = _submit(ctx, emrc, vc_id, exec_role_arn, "2")
    bad_id = _submit(ctx, emrc, vc_id, exec_role_arn, "pi-slices")

    good = _await_terminal(ctx, emrc, vc_id, good_id)
    bad = _await_terminal(ctx, emrc, vc_id, bad_id)

    assert good["state"] == "COMPLETED", (
        f"the job run given a numeric argument ended {good['state']!r} "
        f"(failureReason={good.get('failureReason')!r}, details={good.get('stateDetails')!r})"
    )
    assert "failureReason" not in good, (
        f"a COMPLETED job run carries failureReason {good.get('failureReason')!r}"
    )
    assert bad["state"] == "FAILED", (
        f"the job run whose driver throws ended {bad['state']!r}, not 'FAILED'"
    )
    assert bad.get("failureReason") == "USER_ERROR", (
        f"the job run whose driver throws reports failureReason {bad.get('failureReason')!r}"
    )
    assert bad["finishedAt"] >= bad["createdAt"], (
        f"finishedAt {bad['finishedAt']!r} precedes createdAt {bad['createdAt']!r}"
    )

    failed_rows = _listed(emrc, vc_id, "FAILED")
    assert sorted(failed_rows) == [bad_id], (
        f"ListJobRuns states=FAILED returned {len(failed_rows)} run(s); "
        f"failing run listed: {bad_id in failed_rows}, completed run listed: {good_id in failed_rows}"
    )
    row = failed_rows[bad_id]
    assert (row["state"], row.get("failureReason")) == ("FAILED", "USER_ERROR"), (
        f"the FAILED listing reports state {row['state']!r} and "
        f"failureReason {row.get('failureReason')!r}"
    )

    done_rows = _listed(emrc, vc_id, "COMPLETED")
    assert sorted(done_rows) == [good_id], (
        f"ListJobRuns states=COMPLETED returned {len(done_rows)} run(s); "
        f"completed run listed: {good_id in done_rows}, failing run listed: {bad_id in done_rows}"
    )
    assert "failureReason" not in done_rows[good_id], (
        f"the COMPLETED listing reports failureReason {done_rows[good_id].get('failureReason')!r}"
    )


def _listed(emrc, vc_id, state):
    """Every job run in the virtual cluster ListJobRuns returns for one state, by id."""
    rows, token = {}, None
    while True:
        kwargs = {"virtualClusterId": vc_id, "states": [state], "maxResults": 50}
        if token:
            kwargs["nextToken"] = token
        page = emrc.list_job_runs(**kwargs)
        rows.update({jr["id"]: jr for jr in page["jobRuns"]})
        token = page.get("nextToken")
        if not token:
            return rows


def _submit(ctx, emrc, vc_id, exec_role_arn, slices):
    """StartJobRun for SparkPi with ``slices`` as its one argument; cleanup ends the run."""
    job_id = emrc.start_job_run(
        name=ctx.unique_name("sim2real-pi-"),
        virtualClusterId=vc_id,
        clientToken=ctx.unique_name("run-"),
        executionRoleArn=exec_role_arn,
        releaseLabel=RELEASE,
        jobDriver={
            "sparkSubmitJobDriver": {
                "entryPoint": SPARK_EXAMPLES,
                "entryPointArguments": [slices],
                "sparkSubmitParameters": SPARK_PARAMS,
            }
        },
        tags=TAG,
    )["id"]
    ctx.on_cleanup(lambda: _end_job(ctx, emrc, vc_id, job_id))
    return job_id


def _await_terminal(ctx, emrc, vc_id, job_id):
    return _poll(
        ctx,
        lambda: emrc.describe_job_run(id=job_id, virtualClusterId=vc_id)["jobRun"],
        lambda jr: jr["state"] in JOB_TERMINAL,
        JOB_TERMINAL_DEADLINE_S,
        f"job run {job_id}",
    )


def _end_job(ctx, emrc, vc_id, job_id):
    """Cancel the run unless it already ended, then wait for a terminal state."""
    describe = lambda: emrc.describe_job_run(id=job_id, virtualClusterId=vc_id)["jobRun"]  # noqa: E731
    if describe()["state"] in JOB_TERMINAL:
        return
    emrc.cancel_job_run(id=job_id, virtualClusterId=vc_id)
    _poll(ctx, describe, lambda jr: jr["state"] in JOB_TERMINAL, TEARDOWN_DEADLINE_S, job_id)


def _start_virtual_cluster(ctx, emrc, eks_name, namespace):
    """CreateVirtualCluster on the new EKS cluster, retried while EMR on EKS still reports
    the cluster unreachable or its namespace missing, as it does just after the cluster
    turns ACTIVE."""
    pending = (
        "is not reachable as its connection is currently being updated",
        f"Required resource {namespace} not found on the cluster.",
    )
    provider = {"type": "EKS", "id": eks_name, "info": {"eksInfo": {"namespace": namespace}}}
    pause = 5.0
    for attempt in range(VC_CONNECT_ATTEMPTS):
        try:
            vc_id = emrc.create_virtual_cluster(
                name=ctx.unique_name("sim2real-vc-"),
                containerProvider=provider,
                clientToken=ctx.unique_name("vc-"),
                tags=TAG,
            )["id"]
            break
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if attempt == VC_CONNECT_ATTEMPTS - 1 or not any(p in message for p in pending):
                raise
            time.sleep(min(pause, _left(ctx, 60)))
            pause = min(pause * 2, 60.0)
    ctx.on_cleanup(lambda: _end_virtual_cluster(ctx, emrc, vc_id))
    return vc_id


def _end_virtual_cluster(ctx, emrc, vc_id):
    describe = lambda: emrc.describe_virtual_cluster(id=vc_id)["virtualCluster"]  # noqa: E731
    if describe()["state"] != "TERMINATED":
        emrc.delete_virtual_cluster(id=vc_id)
    _poll(ctx, describe, lambda vc: vc["state"] == "TERMINATED", TEARDOWN_DEADLINE_S, vc_id)


def _eks_compute(ctx):
    """An EKS cluster with a two-node managed node group and an IAM OIDC provider, plus a job
    execution role its EMR service accounts can assume: (cluster name, namespace, role ARN)."""
    iam, eks = ctx.client("iam"), ctx.client("eks")
    namespace = "default"
    net = ctx.network()
    subnets = [net.subnets[az] for az in net.availability_zones[:3]]

    control_role = _service_role(
        ctx, iam, "eks.amazonaws.com", ["AmazonEKSClusterPolicy"]
    )
    worker_role = _service_role(
        ctx,
        iam,
        "ec2.amazonaws.com",
        ["AmazonEKSWorkerNodePolicy", "AmazonEKS_CNI_Policy", "AmazonEC2ContainerRegistryReadOnly"],
    )

    eks_name = ctx.unique_name("sim2real-sparkfail-")
    pause = 2.0
    for attempt in range(10):
        try:
            eks.create_cluster(
                name=eks_name,
                roleArn=control_role,
                resourcesVpcConfig={
                    "subnetIds": subnets,
                    "endpointPublicAccess": True,
                    "endpointPrivateAccess": False,
                },
                accessConfig={"authenticationMode": "API_AND_CONFIG_MAP"},
                tags=TAG,
            )
            break
        except ClientError as exc:
            # EKS refuses a role it cannot assume yet; a freshly created role becomes usable.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    ctx.on_cleanup(
        _gone_after(
            ctx,
            lambda: eks.delete_cluster(name=eks_name),
            lambda: eks.describe_cluster(name=eks_name),
            "ResourceNotFoundException",
        )
    )
    cluster = _poll(
        ctx,
        lambda: eks.describe_cluster(name=eks_name)["cluster"],
        lambda c: _settled(c, "EKS cluster"),
        EKS_ACTIVE_DEADLINE_S,
        "EKS cluster",
    )

    group = ctx.unique_name("sim2real-workers-")
    eks.create_nodegroup(
        clusterName=eks_name,
        nodegroupName=group,
        nodeRole=worker_role,
        subnets=subnets,
        instanceTypes=["m6i.xlarge"],
        scalingConfig={"minSize": 2, "maxSize": 2, "desiredSize": 2},
        tags=TAG,
    )
    ctx.on_cleanup(
        _gone_after(
            ctx,
            lambda: eks.delete_nodegroup(clusterName=eks_name, nodegroupName=group),
            lambda: eks.describe_nodegroup(clusterName=eks_name, nodegroupName=group),
            "ResourceNotFoundException",
        )
    )

    issuer = cluster["identity"]["oidc"]["issuer"].removeprefix("https://")
    oidc_arn = iam.create_open_id_connect_provider(
        Url=f"https://{issuer}",
        ClientIDList=["sts.amazonaws.com"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["OpenIDConnectProviderArn"]
    ctx.on_cleanup(
        _swallow_missing(
            lambda: iam.delete_open_id_connect_provider(OpenIDConnectProviderArn=oidc_arn),
            "NoSuchEntity",
        )
    )
    exec_name = ctx.unique_name("sim2real-sparkexec-")
    web_identity = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Federated": oidc_arn},
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringLike": {
                        f"{issuer}:sub": f"system:serviceaccount:{namespace}:emr-containers-sa-*"
                    }
                },
            }
        ],
    }
    exec_arn = iam.create_role(
        RoleName=exec_name,
        AssumeRolePolicyDocument=json.dumps(web_identity),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=exec_name), "NoSuchEntity"))

    _poll(
        ctx,
        lambda: eks.describe_nodegroup(clusterName=eks_name, nodegroupName=group)["nodegroup"],
        lambda ng: _settled(ng, "node group"),
        NODES_ACTIVE_DEADLINE_S,
        "node group",
    )
    return eks_name, namespace, exec_arn


def _settled(resource, label):
    """True once ACTIVE; a status other than CREATING or ACTIVE fails at once."""
    status = resource["status"]
    assert status in ("CREATING", "ACTIVE"), f"the {label} reached status {status!r}"
    return status == "ACTIVE"


def _service_role(ctx, iam, principal, managed):
    """A role ``principal`` may assume, with the statements of the named AWS-managed policies inline."""
    name = ctx.unique_name("sim2real-sparkfail-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in managed:
        iam.put_role_policy(RoleName=name, PolicyName=policy,
                            PolicyDocument=_inline_document(ctx, policy))
        ctx.on_cleanup(
            _swallow_missing(
                lambda p=policy: iam.delete_role_policy(RoleName=name, PolicyName=p),
                "NoSuchEntity",
            )
        )
    return arn


def _swallow_missing(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def cleanup():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return cleanup


def _gone_after(ctx, delete, describe, not_found):
    """A cleanup that deletes, then polls ``describe`` until it raises ``not_found``."""

    def cleanup():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != not_found:
                raise
            return

        def absent():
            try:
                describe()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == not_found:
                    return True
                raise
            return False

        _poll(ctx, absent, bool, TEARDOWN_DEADLINE_S, "deletion")

    return cleanup


def _left(ctx, cap):
    left = ctx.time_left()
    return cap if left is None else max(0.0, min(cap, left - 5))


def _poll(ctx, read, done, deadline_s, label):
    """Read until ``done(value)``, backing off from 2 s to 30 s, within the time left."""
    deadline = time.monotonic() + _left(ctx, deadline_s)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{label} did not settle before the deadline: {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

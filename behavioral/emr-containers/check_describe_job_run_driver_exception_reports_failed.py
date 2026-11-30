"""describe-job-run-driver-exception-reports-failed."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "describe-job-run-driver-exception-reports-failed"
GROUP = "job-run-failure"
SERVICES = ["emr-containers"]

EKS_READY_TIMEOUT_S = 1200
EKS_GONE_TIMEOUT_S = 900
NODES_READY_TIMEOUT_S = 900
NODES_GONE_TIMEOUT_S = 900
VC_CONNECT_TIMEOUT_S = 420
VC_GONE_TIMEOUT_S = 300
RUNS_TERMINAL_TIMEOUT_S = 900
RUN_STOP_TIMEOUT_S = 300
EMR_RELEASE = "emr-6.15.0-latest"
NAMESPACE = "default"
TERMINAL = ("COMPLETED", "FAILED", "CANCELLED")
STOPPED_VC = ("TERMINATED", "ARRESTED")
RESOURCE_ID = re.compile(r"[0-9a-z]{1,64}")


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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A run whose Spark driver throws reads FAILED, USER_ERROR, a stateDetails string, finishedAt >=
    createdAt; its twin with a valid argument reads COMPLETED. ListJobRuns FAILED holds the
    failed run, not the twin; COMPLETED holds the twin, not the failed run.

    Reference: https://docs.aws.amazon.com/emr/latest/EMR-on-EKS-DevelopmentGuide/emr-eks-jobs-states.html
    """
    emrc = ctx.client("emr-containers")
    eks_name, exec_role_arn = _eks_compute(ctx)

    vc_id = _open_virtual_cluster(ctx, emrc, eks_name)
    ctx.on_cleanup(lambda v=vc_id: _close_virtual_cluster(emrc, v))
    assert RESOURCE_ID.fullmatch(vc_id), f"virtual cluster id {vc_id!r} is not [0-9a-z]{{1,64}}"

    good_id = _submit_pi(ctx, emrc, vc_id, exec_role_arn, "2")
    bad_id = _submit_pi(ctx, emrc, vc_id, exec_role_arn, "two")
    for job_id in (good_id, bad_id):
        assert RESOURCE_ID.fullmatch(job_id), f"job run id {job_id!r} is not [0-9a-z]{{1,64}}"
    assert good_id != bad_id, f"two StartJobRun calls returned the same id {good_id!r}"

    runs = _await_terminal(emrc, vc_id, [good_id, bad_id])
    good, bad = runs[good_id], runs[bad_id]

    assert good["state"] == "COMPLETED", (
        f"control SparkPi run with slices '2' ended {good['state']!r}, "
        f"failureReason={good.get('failureReason')!r}"
    )
    assert "failureReason" not in good, (
        f"a COMPLETED run carries failureReason={good.get('failureReason')!r}"
    )
    assert bad["state"] == "FAILED", (
        f"SparkPi run with non-numeric slices 'two' ended {bad['state']!r}, expected 'FAILED'"
    )
    assert bad.get("failureReason") == "USER_ERROR", (
        f"failed run failureReason={bad.get('failureReason')!r}, expected 'USER_ERROR'"
    )
    details = bad.get("stateDetails")
    assert isinstance(details, str) and details.strip(), (
        f"the FAILED run's stateDetails is {details!r}, expected a non-blank string"
    )
    assert bad["finishedAt"] >= bad["createdAt"], (
        f"FAILED run finishedAt={bad['finishedAt']!r} precedes createdAt={bad['createdAt']!r}"
    )

    failed_ids = _list_run_ids(emrc, vc_id, "FAILED")
    completed_ids = _list_run_ids(emrc, vc_id, "COMPLETED")
    assert bad_id in failed_ids and good_id not in failed_ids, (
        f"ListJobRuns FAILED holds the failed run: {bad_id in failed_ids}, "
        f"the control: {good_id in failed_ids}"
    )
    assert good_id in completed_ids and bad_id not in completed_ids, (
        f"ListJobRuns COMPLETED holds the control: {good_id in completed_ids}, "
        f"the failed run: {bad_id in completed_ids}"
    )


def _submit_pi(ctx, emrc, vc_id, exec_role_arn, slices):
    """Start the bundled SparkPi with one argument; register a cancel that waits it out."""
    job_id = emrc.start_job_run(
        name=ctx.unique_name("sim2real-pi-"),
        virtualClusterId=vc_id,
        clientToken=ctx.unique_name("ct-"),
        executionRoleArn=exec_role_arn,
        releaseLabel=EMR_RELEASE,
        jobDriver={
            "sparkSubmitJobDriver": {
                "entryPoint": "local:///usr/lib/spark/examples/jars/spark-examples.jar",
                "entryPointArguments": [slices],
                "sparkSubmitParameters": (
                    "--class org.apache.spark.examples.SparkPi"
                    " --conf spark.executor.instances=1 --conf spark.executor.cores=1"
                    " --conf spark.executor.memory=1G --conf spark.driver.cores=1"
                    " --conf spark.driver.memory=1G"
                ),
            }
        },
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda j=job_id: _stop_run(emrc, vc_id, j))
    return job_id


def _await_terminal(emrc, vc_id, job_ids):
    """Poll each run until it reaches a terminal state; raise at the deadline."""
    deadline = time.monotonic() + RUNS_TERMINAL_TIMEOUT_S
    delay = 2.0
    while True:
        runs = {j: emrc.describe_job_run(id=j, virtualClusterId=vc_id)["jobRun"] for j in job_ids}
        if all(r["state"] in TERMINAL for r in runs.values()):
            return runs
        if time.monotonic() > deadline:
            raise AssertionError(
                f"job runs not terminal in {RUNS_TERMINAL_TIMEOUT_S}s: "
                f"{sorted(r['state'] for r in runs.values())!r}"
            )
        delay = _pause(delay)


def _list_run_ids(emrc, vc_id, state):
    ids = set()
    for page in emrc.get_paginator("list_job_runs").paginate(
        virtualClusterId=vc_id, states=[state]
    ):
        ids.update(r["id"] for r in page["jobRuns"])
    return ids


def _stop_run(emrc, vc_id, job_id):
    """Cancel a run that is still live and wait until it is terminal."""
    from botocore.exceptions import ClientError

    state = emrc.describe_job_run(id=job_id, virtualClusterId=vc_id)["jobRun"]["state"]
    if state in TERMINAL:
        return
    try:
        emrc.cancel_job_run(id=job_id, virtualClusterId=vc_id)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ValidationException":
            raise
    deadline = time.monotonic() + RUN_STOP_TIMEOUT_S
    delay = 2.0
    while emrc.describe_job_run(id=job_id, virtualClusterId=vc_id)["jobRun"]["state"] not in TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"job run still live {RUN_STOP_TIMEOUT_S}s after its cancel")
        delay = _pause(delay)


def _open_virtual_cluster(ctx, emrc, eks_name):
    """CreateVirtualCluster, retried while EMR still cannot see the freshly ACTIVE cluster."""
    from botocore.exceptions import ClientError

    waiting_for = (
        "connection is currently being updated",
        f"Required resource {NAMESPACE} not found on the cluster.",
    )
    deadline = time.monotonic() + VC_CONNECT_TIMEOUT_S
    while True:
        try:
            return emrc.create_virtual_cluster(
                name=ctx.unique_name("sim2real-vc-"),
                clientToken=ctx.unique_name("ct-"),
                containerProvider={
                    "type": "EKS",
                    "id": eks_name,
                    "info": {"eksInfo": {"namespace": NAMESPACE}},
                },
                tags={"sim2real": CHECK},
            )["id"]
        except ClientError as err:
            text = err.response["Error"].get("Message", "")
            if time.monotonic() > deadline or not any(w in text for w in waiting_for):
                raise
            time.sleep(2)


def _close_virtual_cluster(emrc, vc_id):
    """Delete the virtual cluster and wait until it reads stopped, before its EKS cluster goes."""
    from botocore.exceptions import ClientError

    state = emrc.describe_virtual_cluster(id=vc_id)["virtualCluster"]["state"]
    if state not in STOPPED_VC:
        emrc.delete_virtual_cluster(id=vc_id)
    deadline = time.monotonic() + VC_GONE_TIMEOUT_S
    delay = 2.0
    while True:
        try:
            state = emrc.describe_virtual_cluster(id=vc_id)["virtualCluster"]["state"]
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state in STOPPED_VC:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"virtual cluster still {state!r} after {VC_GONE_TIMEOUT_S}s")
        delay = _pause(delay)


def _eks_compute(ctx):
    """An EKS cluster with two worker nodes and a job execution role its EMR service accounts
    may assume through the cluster's OIDC issuer; returns (cluster name, role ARN)."""
    ec2, iam, eks = ctx.client("ec2"), ctx.client("iam"), ctx.client("eks")
    net = ctx.network()
    zones = {}
    for sn in ec2.describe_subnets(SubnetIds=list(net.subnet_ids))["Subnets"]:
        zones.setdefault(sn["AvailabilityZone"], sn["SubnetId"])
    subnets = [zones[z] for z in sorted(zones)][:3]
    assert len(subnets) >= 2, f"EKS needs subnets in two zones; the network spans {sorted(zones)!r}"

    control_role = _service_role(
        ctx, iam, "eks.amazonaws.com", ["AmazonEKSClusterPolicy"]
    )
    worker_role = _service_role(
        ctx,
        iam,
        "ec2.amazonaws.com",
        [
            "AmazonEKSWorkerNodePolicy",
            "AmazonEKS_CNI_Policy",
            "AmazonEC2ContainerRegistryReadOnly",
        ],
    )

    name = ctx.unique_name("sim2real-jrf-eks-")
    _create_cluster(eks, name, control_role, subnets)
    ctx.on_cleanup(
        lambda: _remove_and_wait(
            lambda: eks.delete_cluster(name=name),
            lambda: eks.describe_cluster(name=name),
            EKS_GONE_TIMEOUT_S,
        )
    )
    cluster = _until_active(lambda: eks.describe_cluster(name=name)["cluster"], EKS_READY_TIMEOUT_S)

    pool = ctx.unique_name("sim2real-jrf-ng-")
    eks.create_nodegroup(
        clusterName=name,
        nodegroupName=pool,
        nodeRole=worker_role,
        subnets=subnets,
        instanceTypes=["m5.xlarge"],
        scalingConfig={"minSize": 2, "maxSize": 2, "desiredSize": 2},
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        lambda: _remove_and_wait(
            lambda: eks.delete_nodegroup(clusterName=name, nodegroupName=pool),
            lambda: eks.describe_nodegroup(clusterName=name, nodegroupName=pool),
            NODES_GONE_TIMEOUT_S,
        )
    )

    issuer = cluster["identity"]["oidc"]["issuer"].removeprefix("https://")
    oidc_arn = iam.create_open_id_connect_provider(
        Url=f"https://{issuer}",
        ClientIDList=["sts.amazonaws.com"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["OpenIDConnectProviderArn"]
    ctx.on_cleanup(lambda: iam.delete_open_id_connect_provider(OpenIDConnectProviderArn=oidc_arn))

    web_trust = {
        "Effect": "Allow",
        "Principal": {"Federated": oidc_arn},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {
            "StringLike": {f"{issuer}:sub": f"system:serviceaccount:{NAMESPACE}:emr-containers-sa-*"}
        },
    }
    job_role = ctx.unique_name("sim2real-jrf-job-")
    job_role_arn = iam.create_role(
        RoleName=job_role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [web_trust]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=job_role))

    _until_active(
        lambda: eks.describe_nodegroup(clusterName=name, nodegroupName=pool)["nodegroup"],
        NODES_READY_TIMEOUT_S,
    )
    return name, job_role_arn


def _create_cluster(eks, name, role_arn, subnets):
    """CreateCluster, retried while IAM has not yet let EKS assume the new role."""
    from botocore.exceptions import ClientError

    for attempt in range(8):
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
                tags={"sim2real": CHECK},
            )
            return
        except ClientError as err:
            if err.response["Error"]["Code"] != "InvalidParameterException" or attempt == 7:
                raise
            time.sleep(2 * (attempt + 1))


def _service_role(ctx, iam, service, managed_policies):
    role = ctx.unique_name("sim2real-jrf-svc-")
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(doc),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role))
    for policy in managed_policies:
        iam.put_role_policy(RoleName=role, PolicyName=policy,
                            PolicyDocument=_inline_document(ctx, policy))
        ctx.on_cleanup(lambda p=policy: iam.delete_role_policy(RoleName=role, PolicyName=p))
    return arn


def _pause(delay):
    """Sleep, then return the next delay: back off from 2 s to 20 s so long waits stay cheap."""
    time.sleep(delay)
    return min(delay * 1.5, 20.0)


def _until_active(read, timeout_s):
    deadline = time.monotonic() + timeout_s
    delay = 2.0
    while True:
        item = read()
        if item["status"] == "ACTIVE":
            return item
        assert item["status"] == "CREATING", f"resource left CREATING for {item['status']!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"resource not ACTIVE after {timeout_s}s")
        delay = _pause(delay)


def _remove_and_wait(delete, read, timeout_s):
    """Delete, then read until the resource's own not-found answer; raise at the deadline."""
    from botocore.exceptions import ClientError

    try:
        delete()
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + timeout_s
    delay = 2.0
    while time.monotonic() < deadline:
        try:
            read()
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        delay = _pause(delay)
    raise AssertionError(f"resource still present {timeout_s}s after its delete")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

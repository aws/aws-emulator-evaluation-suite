"""job-run-driver-exit-reports-user-error."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "job-run-driver-exit-reports-user-error"
GROUP = "native-protocol"
SERVICES = ["emr-containers"]

EKS_ACTIVE_DEADLINE_S = 1200
NODES_ACTIVE_DEADLINE_S = 900
EKS_GONE_DEADLINE_S = 600
NODES_GONE_DEADLINE_S = 600
VC_ADMIT_DEADLINE_S = 600
RUN_TERMINAL_DEADLINE_S = 900
LISTED_DEADLINE_S = 120
VC_GONE_DEADLINE_S = 180

RELEASE = "emr-7.2.0-latest"
PI_SCRIPT = "local:///usr/lib/spark/examples/src/main/python/pi.py"
TERMINAL = ("COMPLETED", "FAILED", "CANCELLED")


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


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, done, deadline_s, what):
    """Read until ``done(value)``, backing off from 2 s; raise at the deadline or the budget."""
    left = ctx.time_left()
    budget = deadline_s if left is None else min(deadline_s, max(left - 30, 1))
    stop = time.monotonic() + budget
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not reached within {budget:.0f} s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _gone(ctx, delete, read, deadline_s, what):
    """Delete, then read until the resource answers ResourceNotFoundException."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return

    def absent():
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait(ctx, absent, bool, deadline_s, f"{what} deleted")


def _role(ctx, iam, name, trust, managed):
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in managed:
        iam.put_role_policy(RoleName=name, PolicyName=policy,
                            PolicyDocument=_inline_document(ctx, policy))
        ctx.on_cleanup(
            _teardown(
                lambda p=policy: iam.delete_role_policy(RoleName=name, PolicyName=p),
                "NoSuchEntity",
            )
        )
    return arn


def _service_trust(service):
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }


def _compute(ctx):
    """An API-authenticated EKS cluster with one managed node and its IAM OIDC provider.

    Returns (cluster name, node group name, OIDC issuer host, provider ARN).
    """
    iam = ctx.client("iam")
    eks = ctx.client("eks")
    subnets = list(ctx.network().subnet_ids)[:3]
    assert len(subnets) >= 2, f"EKS needs subnets in two zones; the network offers {subnets!r}"

    control_role = _role(
        ctx,
        iam,
        ctx.unique_name("sim2real-emrc-cp-"),
        _service_trust("eks.amazonaws.com"),
        ["AmazonEKSClusterPolicy"],
    )
    worker_role = _role(
        ctx,
        iam,
        ctx.unique_name("sim2real-emrc-wk-"),
        _service_trust("ec2.amazonaws.com"),
        [
            "AmazonEKSWorkerNodePolicy",
            "AmazonEKS_CNI_Policy",
            "AmazonEC2ContainerRegistryReadOnly",
        ],
    )

    cluster = ctx.unique_name("sim2real-emrc-ue-")
    for attempt in range(10):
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
            # A role created moments ago is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 20))
    ctx.on_cleanup(
        lambda: _gone(
            ctx,
            lambda: eks.delete_cluster(name=cluster),
            lambda: eks.describe_cluster(name=cluster),
            EKS_GONE_DEADLINE_S,
            f"EKS cluster {cluster}",
        )
    )
    described = _wait(
        ctx,
        lambda: eks.describe_cluster(name=cluster)["cluster"],
        lambda c: c["status"] in ("ACTIVE", "FAILED"),
        EKS_ACTIVE_DEADLINE_S,
        "EKS cluster ACTIVE",
    )
    assert described["status"] == "ACTIVE", f"EKS cluster ended {described['status']!r}"

    nodes = ctx.unique_name("sim2real-emrc-ng-")
    eks.create_nodegroup(
        clusterName=cluster,
        nodegroupName=nodes,
        nodeRole=worker_role,
        subnets=subnets,
        instanceTypes=["m5.xlarge"],
        scalingConfig={"minSize": 1, "maxSize": 1, "desiredSize": 1},
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        lambda: _gone(
            ctx,
            lambda: eks.delete_nodegroup(clusterName=cluster, nodegroupName=nodes),
            lambda: eks.describe_nodegroup(clusterName=cluster, nodegroupName=nodes),
            NODES_GONE_DEADLINE_S,
            f"node group {nodes}",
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
    return cluster, nodes, issuer, provider


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A job whose own PySpark driver raises ends FAILED with failureReason USER_ERROR, and
    ListJobRuns reports that run with the same state and reason.
    """
    emrc = ctx.client("emr-containers")
    eks = ctx.client("eks")
    iam = ctx.client("iam")
    namespace = "default"

    cluster, nodes, issuer, provider = _compute(ctx)
    runner_role = _role(
        ctx,
        iam,
        ctx.unique_name("sim2real-emrc-run-"),
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Federated": provider},
                    "Action": "sts:AssumeRoleWithWebIdentity",
                    "Condition": {
                        "StringLike": {
                            f"{issuer}:sub": f"system:serviceaccount:{namespace}:emr-containers-sa-*"
                        }
                    },
                }
            ],
        },
        [],
    )
    group = _wait(
        ctx,
        lambda: eks.describe_nodegroup(clusterName=cluster, nodegroupName=nodes)["nodegroup"],
        lambda g: g["status"] in ("ACTIVE", "CREATE_FAILED"),
        NODES_ACTIVE_DEADLINE_S,
        "node group ACTIVE",
    )
    assert group["status"] == "ACTIVE", f"node group ended {group['status']!r}: {group.get('health')!r}"

    provider_spec = {"type": "EKS", "id": cluster, "info": {"eksInfo": {"namespace": namespace}}}
    vc_name = ctx.unique_name("sim2real-emrc-vc-")
    vc_id = None
    pause = 2.0
    stop = time.monotonic() + VC_ADMIT_DEADLINE_S
    for _ in range(25):
        try:
            vc_id = emrc.create_virtual_cluster(
                name=vc_name,
                clientToken=vc_name,
                containerProvider=provider_spec,
                tags={"sim2real": CHECK},
            )["id"]
            break
        except ClientError as exc:
            # A new cluster is refused as unreachable, then its namespace as missing, until
            # EMR on EKS has finished registering its own access to it.
            message = exc.response["Error"].get("Message", "")
            waiting = "connection is currently being updated" in message or (
                f"Required resource {namespace} not found" in message
            )
            if not waiting or time.monotonic() > stop:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 30.0)
    assert vc_id, f"CreateVirtualCluster was still refused after its retries for {cluster!r}"

    def _drop_vc(vid=vc_id):
        try:
            emrc.delete_virtual_cluster(id=vid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ValidationException"):
                raise
        _wait(
            ctx,
            lambda: emrc.describe_virtual_cluster(id=vid)["virtualCluster"]["state"],
            lambda s: s == "TERMINATED",
            VC_GONE_DEADLINE_S,
            "virtual cluster TERMINATED",
        )

    ctx.on_cleanup(_drop_vc)

    job_name = ctx.unique_name("sim2real-emrc-pi-")
    started = emrc.start_job_run(
        name=job_name,
        virtualClusterId=vc_id,
        clientToken=job_name,
        executionRoleArn=runner_role,
        releaseLabel=RELEASE,
        jobDriver={
            "sparkSubmitJobDriver": {
                "entryPoint": PI_SCRIPT,
                # The script parses its first argument as a partition count and raises on this.
                "entryPointArguments": ["sim2real-not-a-count"],
                "sparkSubmitParameters": (
                    "--conf spark.executor.instances=1 --conf spark.executor.cores=1 "
                    "--conf spark.executor.memory=1G --conf spark.driver.memory=1G"
                ),
            }
        },
        tags={"sim2real": CHECK},
    )
    run_id = started["id"]

    def _stop_run(rid=run_id):
        state = emrc.describe_job_run(id=rid, virtualClusterId=vc_id)["jobRun"]["state"]
        if state in TERMINAL:
            return
        if state != "CANCEL_PENDING":
            emrc.cancel_job_run(id=rid, virtualClusterId=vc_id)
        _wait(
            ctx,
            lambda: emrc.describe_job_run(id=rid, virtualClusterId=vc_id)["jobRun"]["state"],
            lambda s: s in TERMINAL,
            VC_GONE_DEADLINE_S,
            "job run terminal",
        )

    ctx.on_cleanup(_stop_run)
    assert started["virtualClusterId"] == vc_id, (
        f"StartJobRun answered virtual cluster {started['virtualClusterId']!r}, not the one it ran on"
    )

    final = _wait(
        ctx,
        lambda: emrc.describe_job_run(id=run_id, virtualClusterId=vc_id)["jobRun"],
        lambda jr: jr["state"] in TERMINAL,
        RUN_TERMINAL_DEADLINE_S,
        "job run terminal",
    )
    seen = (final["state"], final.get("failureReason"))
    assert seen == ("FAILED", "USER_ERROR"), (
        f"a run whose driver raised ended {seen!r}, expected ('FAILED', 'USER_ERROR'); "
        f"stateDetails={final.get('stateDetails')!r}"
    )
    assert final["finishedAt"] >= final["createdAt"], (
        f"finishedAt {final['finishedAt']!r} precedes createdAt {final['createdAt']!r}"
    )
    assert final["releaseLabel"] == RELEASE, f"the run reports release {final['releaseLabel']!r}"

    def _listed():
        rows = []
        pages = emrc.get_paginator("list_job_runs").paginate(
            virtualClusterId=vc_id, states=["FAILED"]
        )
        for page in pages:
            rows.extend(r for r in page["jobRuns"] if r["id"] == run_id)
        return rows

    rows = _wait(ctx, _listed, bool, LISTED_DEADLINE_S, "the run listed among FAILED runs")
    assert len(rows) == 1, f"ListJobRuns returned the run {len(rows)} times"
    listed = (rows[0]["state"], rows[0].get("failureReason"), rows[0]["name"])
    assert listed == ("FAILED", "USER_ERROR", job_name), (
        f"ListJobRuns reports the run as {listed!r}, expected ('FAILED', 'USER_ERROR', {job_name!r})"
    )

    running = []
    for page in emrc.get_paginator("list_job_runs").paginate(
        virtualClusterId=vc_id, states=["RUNNING", "COMPLETED"]
    ):
        running.extend(r["id"] for r in page["jobRuns"])
    assert run_id not in running, "the failed run is also listed under RUNNING or COMPLETED"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

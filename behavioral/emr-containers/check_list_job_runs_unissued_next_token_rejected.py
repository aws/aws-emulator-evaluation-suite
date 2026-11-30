"""list-job-runs-unissued-next-token-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-job-runs-unissued-next-token-rejected"
GROUP = "data-plane"
SERVICES = ["emr-containers"]

EKS_READY_TIMEOUT_S = 1200
EKS_GONE_TIMEOUT_S = 840
VC_CONNECT_TIMEOUT_S = 480
RUN_SETTLE_TIMEOUT_S = 240
RELEASE = "emr-6.15.0-latest"
ENTRY = "local:///usr/lib/spark/examples/src/main/python/pi.py"


def _managed_document(ctx) -> str:
    """The statements of the AWS-managed AmazonEKSClusterPolicy policy, as an inline policy."""
    return json.dumps({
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
    })


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ListJobRuns follows the nextToken it issued to the next page, and refuses with
    ValidationException a nextToken it never issued, listing nothing for it.

    Reference: https://docs.aws.amazon.com/emr-on-eks/latest/APIReference/API_ListJobRuns.html
    """
    emrc = ctx.client("emr-containers")
    exec_role = _execution_role(ctx)
    cluster = _node_less_cluster(ctx)
    vc_id = _register_virtual_cluster(ctx, emrc, cluster)

    submitted = []
    for label in ("first", "second"):
        run_id = emrc.start_job_run(
            virtualClusterId=vc_id,
            name=ctx.unique_name(f"sim2real-{label}-"),
            clientToken=ctx.unique_name("ct-"),
            executionRoleArn=exec_role,
            releaseLabel=RELEASE,
            jobDriver={"sparkSubmitJobDriver": {"entryPoint": ENTRY}},
            tags={"sim2real": CHECK},
        )["id"]
        ctx.on_cleanup(lambda rid=run_id: _cancel_and_settle(ctx, emrc, vc_id, rid))
        assert re.fullmatch(r"[0-9a-z]{1,64}", run_id), (
            f"StartJobRun returned an id of {len(run_id)} characters outside [0-9a-z]"
        )
        submitted.append(run_id)

    # Positive control: the token page one issued yields the rest of the listing.
    first, issued = _first_page_with_token(emrc, vc_id, set(submitted))
    assert isinstance(issued, str) and issued, f"page one issued a nextToken of {type(issued)}"
    assert len(first) == 1, f"maxResults=1 returned {len(first)} job runs: {first!r}"
    second = emrc.list_job_runs(virtualClusterId=vc_id, maxResults=1, nextToken=issued)
    seen = first + [j["id"] for j in second["jobRuns"]]
    assert sorted(seen) == sorted(submitted), (
        f"two pages of one job run each should hold both submitted runs exactly once; "
        f"got {len(seen)} ids, {len(set(seen) & set(submitted))} of them submitted"
    )

    # The refused input: a well-formed token of the issued token's length, never issued.
    forged = "Q" * len(issued)
    assert forged != issued, "the forged token must differ from the issued one"
    try:
        answer = emrc.list_job_runs(virtualClusterId=vc_id, maxResults=1, nextToken=forged)
    except ClientError as err:
        code = err.response["Error"]["Code"]
        message = err.response["Error"].get("Message", "")
        status = err.response["ResponseMetadata"]["HTTPStatusCode"]
    else:
        raise AssertionError(
            f"ListJobRuns accepted a nextToken it never issued and listed "
            f"{len(answer.get('jobRuns', []))} job runs"
        )
    assert (status, code) == (400, "ValidationException"), (
        f"expected 400 ValidationException for an unissued nextToken, got {status} {code!r}"
    )
    assert message == "Invalid NextToken Value", f"unexpected refusal message: {message!r}"

    # The issued token still pages after the refusal: the refusal is about the token alone.
    again = emrc.list_job_runs(virtualClusterId=vc_id, maxResults=1, nextToken=issued)
    assert [j["id"] for j in again["jobRuns"]] == [j["id"] for j in second["jobRuns"]], (
        f"the issued token paged to {[j['id'] for j in again['jobRuns']]!r} after the refusal, "
        f"{[j['id'] for j in second['jobRuns']]!r} before it"
    )


def _first_page_with_token(emrc, vc_id, wanted):
    """Poll until a one-item first page lists one of ``wanted`` and carries a nextToken."""
    deadline = time.monotonic() + 120
    while True:
        page = emrc.list_job_runs(virtualClusterId=vc_id, maxResults=1)
        ids = [j["id"] for j in page["jobRuns"]]
        token = page.get("nextToken")
        if token and ids and set(ids) <= wanted:
            return ids, token
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no first page with a nextToken over two job runs: ids={ids!r} "
                f"token present={bool(token)}"
            )
        time.sleep(2)


def _swallow_missing(fn, *codes):
    try:
        fn()
    except ClientError as err:
        if err.response["Error"]["Code"] not in codes:
            raise


def _execution_role(ctx) -> str:
    """An IAM role of the check's own, with no permissions, for StartJobRun to name."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-emrc-run-")
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "emr-containers.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _swallow_missing(lambda: iam.delete_role(RoleName=name),
                                            "NoSuchEntity"))
    return arn


def _node_less_cluster(ctx) -> str:
    """An ACTIVE EKS cluster with API access entries and no nodes, in the run's network."""
    iam = ctx.client("iam")
    eks = ctx.client("eks")
    net = ctx.network()
    zones = list(net.subnets)[:3]
    assert len(zones) >= 2, f"the run network spans {len(zones)} zone(s); EKS needs two"
    role = ctx.unique_name("sim2real-emrc-eks-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _swallow_missing(lambda: iam.delete_role(RoleName=role),
                                            "NoSuchEntity"))
    managed = "AmazonEKSClusterPolicy"
    iam.put_role_policy(RoleName=role, PolicyName=managed,
                        PolicyDocument=_managed_document(ctx))
    ctx.on_cleanup(lambda: _swallow_missing(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=managed), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-emrc-")
    for attempt in range(10):
        try:
            eks.create_cluster(
                name=name,
                roleArn=role_arn,
                resourcesVpcConfig={"subnetIds": [net.subnets[z] for z in zones],
                                    "endpointPublicAccess": True,
                                    "endpointPrivateAccess": False},
                accessConfig={"authenticationMode": "API_AND_CONFIG_MAP"},
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as err:
            # A role created moments ago is not yet assumable by EKS.
            if err.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _drop_cluster(ctx, eks, name))

    deadline = time.monotonic() + min(EKS_READY_TIMEOUT_S, ctx.time_left() or EKS_READY_TIMEOUT_S)
    while True:
        status = eks.describe_cluster(name=name)["cluster"]["status"]
        if status == "ACTIVE":
            return name
        assert status == "CREATING", f"EKS cluster went {status!r} while creating"
        assert time.monotonic() < deadline, f"EKS cluster still {status!r} at its deadline"
        time.sleep(2)


def _drop_cluster(ctx, eks, name) -> None:
    try:
        eks.delete_cluster(name=name)
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + min(EKS_GONE_TIMEOUT_S, ctx.time_left() or EKS_GONE_TIMEOUT_S)
    while time.monotonic() < deadline:
        try:
            eks.describe_cluster(name=name)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("EKS cluster still present after its delete deadline")


def _register_virtual_cluster(ctx, emrc, cluster) -> str:
    """CreateVirtualCluster on the default namespace, waiting out EMR's first connection."""
    # EMR on EKS reaches a just-ACTIVE cluster only after its access entry lands.
    settling = ("is not reachable as its connection is currently being updated",
                "Required resource default not found on the cluster.")
    deadline = time.monotonic() + min(VC_CONNECT_TIMEOUT_S, ctx.time_left() or VC_CONNECT_TIMEOUT_S)
    while True:
        try:
            vc_id = emrc.create_virtual_cluster(
                name=ctx.unique_name("sim2real-vc-"),
                clientToken=ctx.unique_name("ct-"),
                containerProvider={"type": "EKS", "id": cluster,
                                   "info": {"eksInfo": {"namespace": "default"}}},
                tags={"sim2real": CHECK},
            )["id"]
            break
        except ClientError as err:
            text = err.response["Error"].get("Message", "")
            if not any(s in text for s in settling) or time.monotonic() > deadline:
                raise
            time.sleep(2)
    ctx.on_cleanup(lambda: _drop_virtual_cluster(ctx, emrc, vc_id))
    assert re.fullmatch(r"[0-9a-z]{1,64}", vc_id), (
        f"CreateVirtualCluster returned an id of {len(vc_id)} characters outside [0-9a-z]"
    )
    return vc_id


def _drop_virtual_cluster(ctx, emrc, vc_id) -> None:
    """Delete the virtual cluster and wait until it reports TERMINATED or is gone."""
    deadline = time.monotonic() + min(RUN_SETTLE_TIMEOUT_S, ctx.time_left() or RUN_SETTLE_TIMEOUT_S)
    deleted = False
    while True:
        try:
            state = emrc.describe_virtual_cluster(id=vc_id)["virtualCluster"]["state"]
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state == "TERMINATED":
            return
        if not deleted and state in ("RUNNING", "ARRESTED"):
            emrc.delete_virtual_cluster(id=vc_id)
            deleted = True
        if time.monotonic() > deadline:
            raise AssertionError(f"virtual cluster still {state!r} after its delete deadline")
        time.sleep(2)


def _cancel_and_settle(ctx, emrc, vc_id, run_id) -> None:
    """Cancel a job run unless it already ended, and wait for a terminal state."""
    ended = ("CANCELLED", "FAILED", "COMPLETED")
    deadline = time.monotonic() + min(RUN_SETTLE_TIMEOUT_S, ctx.time_left() or RUN_SETTLE_TIMEOUT_S)
    asked = False
    while True:
        state = emrc.describe_job_run(id=run_id, virtualClusterId=vc_id)["jobRun"]["state"]
        if state in ended:
            return
        if not asked and state != "CANCEL_PENDING":
            emrc.cancel_job_run(id=run_id, virtualClusterId=vc_id)
            asked = True
        if time.monotonic() > deadline:
            raise AssertionError(f"job run still {state!r} after cancelling")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

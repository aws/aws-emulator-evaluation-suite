"""list-job-runs-lists-just-started-run."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-job-runs-lists-just-started-run"
GROUP = "data-plane"
SERVICES = ["emr-containers"]

EKS_READY_TIMEOUT_S = 1200
EKS_GONE_TIMEOUT_S = 840
VC_CONNECT_TIMEOUT_S = 480
RUN_SETTLE_TIMEOUT_S = 240
VC_GONE_TIMEOUT_S = 600
RELEASE = "emr-6.15.0-latest"
ENTRY = "local:///usr/lib/spark/examples/src/main/python/pi.py"
COMPARED = ("id", "name", "arn", "virtualClusterId", "releaseLabel", "executionRoleArn",
            "clientToken")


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A job run StartJobRun just accepted is listed by ListJobRuns, once, with the id, name,
    arn, cluster, release, role and client token DescribeJobRun reports; a name filter lists it
    alone, and a later run joins the listing.

    Reference: https://docs.aws.amazon.com/emr-on-eks/latest/APIReference/API_ListJobRuns.html
    """
    emrc = ctx.client("emr-containers")
    exec_role = _execution_role(ctx)
    cluster = _node_less_cluster(ctx)
    vc_id = _register_virtual_cluster(ctx, emrc, cluster)

    started = {}
    for label in ("early", "late"):
        name = ctx.unique_name(f"sim2real-{label}-")
        token = ctx.unique_name("ct-")
        run_id = emrc.start_job_run(
            virtualClusterId=vc_id,
            name=name,
            clientToken=token,
            executionRoleArn=exec_role,
            releaseLabel=RELEASE,
            jobDriver={"sparkSubmitJobDriver": {"entryPoint": ENTRY,
                                                "entryPointArguments": [label]}},
            tags={"sim2real": CHECK},
        )["id"]
        ctx.on_cleanup(lambda rid=run_id: _cancel_and_settle(ctx, emrc, vc_id, rid))
        assert re.fullmatch(r"[0-9a-z]{1,64}", run_id), (
            f"StartJobRun returned an id of {len(run_id)} characters outside [0-9a-z]"
        )
        started[run_id] = (name, token, label)

        listed = _poll_listing(emrc, vc_id, set(started))
        assert sorted(listed) == sorted(started), (
            f"the listing should hold each started run once: {len(listed)} ids listed, "
            f"{len(started)} started, {len(set(listed) & set(started))} in common"
        )
        entry = listed[run_id]
        described = emrc.describe_job_run(id=run_id, virtualClusterId=vc_id)["jobRun"]
        diff = {k: (entry.get(k), described.get(k)) for k in COMPARED
                if entry.get(k) != described.get(k)}
        assert not diff, f"ListJobRuns and DescribeJobRun disagree on {sorted(diff)!r}: {diff!r}"
        expected = {
            "name": name,
            "clientToken": token,
            "virtualClusterId": vc_id,
            "releaseLabel": RELEASE,
            "executionRoleArn": exec_role,
        }
        got = {k: entry.get(k) for k in expected}
        assert got == expected, f"the listed entry does not carry what was submitted: {got!r}"
        driver = {"sparkSubmitJobDriver": {"entryPoint": ENTRY, "entryPointArguments": [label]}}
        assert described.get("jobDriver") == driver, (
            f"DescribeJobRun reports jobDriver {described.get('jobDriver')!r}, submitted {driver!r}"
        )
        arn_shape = (rf"arn:aws[a-zA-Z0-9-]*:emr-containers:{re.escape(ctx.region)}:"
                     rf"{re.escape(ctx.account)}:/virtualclusters/{vc_id}/jobruns/{run_id}")
        assert re.fullmatch(arn_shape, entry["arn"]), (
            "the listed arn should name emr-containers, this Region and account, the virtual "
            f"cluster and the run; got one of {len(entry['arn'])} characters"
        )

        named = _paged(emrc, virtualClusterId=vc_id, name=name)
        assert [j["id"] for j in named] == [run_id], (
            f"a name filter for one run listed {len(named)} entries, "
            f"{sum(j['id'] == run_id for j in named)} of them the run"
        )


def _paged(emrc, **query):
    found, token = [], None
    for _ in range(20):
        page = emrc.list_job_runs(**query, **({"nextToken": token} if token else {}))
        found.extend(page["jobRuns"])
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError("ListJobRuns kept issuing nextTokens over a virtual cluster of two runs")


def _poll_listing(emrc, vc_id, wanted):
    """Poll the whole listing until every ``wanted`` id appears; return id -> entry."""
    deadline = time.monotonic() + 120
    while True:
        entries = _paged(emrc, virtualClusterId=vc_id)
        ids = [j["id"] for j in entries]
        assert len(ids) == len(set(ids)), f"the listing repeats a job run: {ids!r}"
        if wanted <= set(ids):
            return {j["id"]: j for j in entries}
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(wanted - set(ids))} started job run(s) never appeared in ListJobRuns"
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
    name = ctx.unique_name("sim2real-emrc-job-")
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
    """Delete the virtual cluster, re-sending a refused delete a bounded number of times while
    its job runs wind down, and wait until it reports TERMINATED or is gone."""
    deadline = time.monotonic() + min(VC_GONE_TIMEOUT_S, ctx.time_left() or VC_GONE_TIMEOUT_S)
    accepted, sends, next_send, seen, refusal = False, 0, 0.0, [], None
    while True:
        try:
            state = emrc.describe_virtual_cluster(id=vc_id)["virtualCluster"]["state"]
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not seen or seen[-1] != state:
            seen.append(state)
        if state == "TERMINATED":
            return
        if (not accepted or state == "ARRESTED") and sends < 6 and time.monotonic() >= next_send:
            sends += 1
            next_send = time.monotonic() + min(2 ** sends, 60)
            try:
                emrc.delete_virtual_cluster(id=vc_id)
                accepted = True
            except ClientError as err:
                # A cluster whose job runs are still winding down refuses the delete.
                if err.response["Error"]["Code"] != "ValidationException":
                    raise
                refusal = err
        if time.monotonic() > deadline:
            raise AssertionError(
                f"virtual cluster still {state!r} after {sends} delete(s), states seen {seen!r}, "
                f"last refusal {refusal!r}"
            )
        time.sleep(2)


def _cancel_and_settle(ctx, emrc, vc_id, run_id) -> None:
    """Cancel a job run unless it already ended, re-sending a refused cancel a bounded number of
    times while the run moves between states, and wait for a terminal state."""
    ended = ("CANCELLED", "FAILED", "COMPLETED")
    deadline = time.monotonic() + min(RUN_SETTLE_TIMEOUT_S, ctx.time_left() or RUN_SETTLE_TIMEOUT_S)
    accepted, sends, next_send, refusal = False, 0, 0.0, None
    while True:
        state = emrc.describe_job_run(id=run_id, virtualClusterId=vc_id)["jobRun"]["state"]
        if state in ended:
            return
        if (not accepted and state != "CANCEL_PENDING" and sends < 6
                and time.monotonic() >= next_send):
            sends += 1
            next_send = time.monotonic() + min(2 ** sends, 60)
            try:
                emrc.cancel_job_run(id=run_id, virtualClusterId=vc_id)
                accepted = True
            except ClientError as err:
                # A run between states refuses the cancel until it settles.
                if err.response["Error"]["Code"] != "ValidationException":
                    raise
                refusal = err
        if time.monotonic() > deadline:
            raise AssertionError(
                f"job run still {state!r} after {sends} cancel(s), last refusal {refusal!r}"
            )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

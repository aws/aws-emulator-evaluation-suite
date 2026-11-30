"""duplicate-master-placement-config-rejected."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "duplicate-master-placement-config-rejected"
GROUP = "placement-group-validation"
SERVICES = ['emr']


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Two placement-group configs for the "MASTER" role are refused with the exact message, even
    when the two entries are identical: EMR allows at most one entry per instance role.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-plan-ha-launch.html
    """
    # One teardown deadline per run, started by the first teardown that runs.
    teardown_deadline: dict = {}
    emr = ctx.client("emr")
    service_role = _service_role(ctx)
    profile = _instance_profile(ctx)
    subnet_id, _vpc = _subnet(ctx, teardown_deadline)

    # Positive control first: the unmodified shape is accepted, which also proves the fresh
    # instance profile has propagated, so the refusal below is about the one broken field.
    control_id = _launch(ctx, _params(ctx, service_role, profile, subnet_id), teardown_deadline)
    pgs = emr.describe_cluster(ClusterId=control_id)["Cluster"].get("PlacementGroups")
    assert pgs == [{"InstanceRole": "MASTER", "PlacementStrategy": "SPREAD"}], (
        f"control cluster should carry the 'MASTER'/'SPREAD' config, got {pgs!r}"
    )

    bad = _params(ctx, service_role, profile, subnet_id)
    bad["PlacementGroupConfigs"] = [{"InstanceRole": "MASTER", "PlacementStrategy": "SPREAD"}] * 2
    code, message = _rejection(ctx, bad, teardown_deadline)
    expected = (
        "Placement group supports single placement strategy for an instance role. Found "
        "multiple strategy for the following instance role: MASTER"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a duplicated 'MASTER' placement config should be rejected ValidationException {expected!r}, "
        f"got {code!r} {message!r}"
    )
    named = [c["Id"] for c in emr.list_clusters(
        ClusterStates=["STARTING", "BOOTSTRAPPING", "RUNNING", "WAITING"])["Clusters"]
        if c["Name"] == bad["Name"]]
    assert named == [], f"the refused request must create no cluster, found {named!r}"


# ===== helpers =====
# Self-contained: every check file carries its own copy of these helpers.

INSTANCE_TYPE = "m7g.xlarge"
RELEASE_LABEL = "emr-6.15.0"
TERMINAL_STATES = {"TERMINATED", "TERMINATED_WITH_ERRORS"}

_EMR_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "elasticmapreduce.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_EC2_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
# The legacy service policy (not _v2, which only reaches network resources carrying an EMR tag), plus
# the separate placement-group policy: the service-role policy alone does not let EMR create the spread
# placement group a multi-primary cluster asks for.
SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonElasticMapReduceRole"
PLACEMENT_POLICY = "arn:aws:iam::aws:policy/AmazonElasticMapReducePlacementGroupPolicy"
EC2_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonElasticMapReduceforEC2Role"

# Tags at creation propagate to the EC2 instances EMR launches, so they carry the check's tags.
MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-scn"},
]


#: All teardowns of one run share one retry deadline: budget.cleanup_timeout('behavioral/emr')
#: (900 s) less a margin, so the runner never cuts the chain before the VPC delete.
_CLEANUP_S = 840.0


def _cleanup_deadline(teardown_deadline) -> float:
    """The monotonic instant all of this run's teardowns stop retrying at."""
    return teardown_deadline.setdefault("t", time.monotonic() + _CLEANUP_S)


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _retry_iam_delete(fn, attempts=8, delay_s=10.0) -> None:
    """An IAM delete, retrying DeleteConflict: IAM can still see a profile in use just after the
    cluster terminated. Bounded; a failure that is not DeleteConflict, or the last attempt, raises."""
    for i in range(attempts):
        try:
            fn()
            return
        except Exception as exc:  # noqa: BLE001 - teardown
            if "NoSuchEntity" in str(exc):
                return
            if "DeleteConflict" not in str(exc) or i == attempts - 1:
                raise RuntimeError(f"IAM delete failed: {exc}") from exc
            time.sleep(delay_s)


def _service_role(ctx, *, policies=(SERVICE_POLICY, PLACEMENT_POLICY)) -> str:
    """An EMR service role under a unique name, teardown registered right after each create."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-emr-svc-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_EMR_TRUST)
    ctx.on_cleanup(lambda: _retry_iam_delete(lambda: iam.delete_role(RoleName=name)))
    for arn in policies:
        iam.attach_role_policy(RoleName=name, PolicyArn=arn)
        ctx.on_cleanup(lambda a=arn: _retry_iam_delete(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=a)))
    return name


def _instance_profile(ctx) -> str:
    """The EC2 role plus an instance profile of the same name (RunJobFlow's JobFlowRole is a
    PROFILE name). LIFO teardown yields the only order IAM accepts."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-emr-ec2-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_EC2_TRUST)
    ctx.on_cleanup(lambda: _retry_iam_delete(lambda: iam.delete_role(RoleName=name)))
    iam.attach_role_policy(RoleName=name, PolicyArn=EC2_POLICY)
    ctx.on_cleanup(lambda: _retry_iam_delete(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=EC2_POLICY)))
    iam.create_instance_profile(InstanceProfileName=name)
    ctx.on_cleanup(lambda: _retry_iam_delete(
        lambda: iam.delete_instance_profile(InstanceProfileName=name)))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(lambda: _retry_iam_delete(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name)))
    return name


def _subnet(ctx, teardown_deadline) -> tuple[str, str]:
    """A private subnet of a VPC this check creates, in an AZ that offers INSTANCE_TYPE: (subnet id,
    vpc id). No internet gateway is attached, so nothing the cluster launches is reachable from
    outside.
    """
    ec2 = ctx.client("ec2")
    offered = sorted(
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    )
    assert offered, f"no availability zone in {ctx.region} offers {INSTANCE_TYPE}"
    tags = [{"ResourceType": "vpc", "Tags": MANAGED_TAGS}]
    vpc_id = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=tags)["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_when_free(
        ctx, lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound", teardown_deadline))
    ctx.on_cleanup(lambda: _delete_emr_default_security_groups(ctx, vpc_id, teardown_deadline))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.62.1.0/24", AvailabilityZone=offered[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": MANAGED_TAGS}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_when_free(
        ctx, lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound", teardown_deadline))
    return subnet_id, vpc_id


def _params(ctx, service_role, profile, subnet_id, *, primaries=3, cores=1):
    """The baseline cluster shape as RunJobFlow arguments: 3 "MASTER" + 1 "CORE" m7g.xlarge,
    a "MASTER"/"SPREAD" placement group, keep-alive, protection requested OFF."""
    groups = [{"Name": "Primary", "InstanceRole": "MASTER", "InstanceType": INSTANCE_TYPE,
               "InstanceCount": primaries}]
    if cores:
        groups.append({"Name": "Core", "InstanceRole": "CORE", "InstanceType": INSTANCE_TYPE,
                       "InstanceCount": cores})
    return {
        "Name": ctx.unique_name("sim2real-scn-emr-mm-"),
        "ReleaseLabel": RELEASE_LABEL,
        "Instances": {
            "InstanceGroups": groups,
            "Ec2SubnetId": subnet_id,
            "KeepJobFlowAliveWhenNoSteps": True,
            "TerminationProtected": False,
        },
        "PlacementGroupConfigs": [{"InstanceRole": "MASTER", "PlacementStrategy": "SPREAD"}],
        "Applications": [{"Name": "Hadoop"}],
        "JobFlowRole": profile,
        "ServiceRole": service_role,
        "VisibleToAllUsers": True,
        "Tags": MANAGED_TAGS,
        # Cost net: an abandoned keep-alive cluster self-terminates once idle.
        "AutoTerminationPolicy": {"IdleTimeout": 900},
    }


def _state(ctx, cluster_id: str) -> str:
    return ctx.client("emr").describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"]


def _terminate(ctx, cluster_id: str, teardown_deadline) -> str:
    """Teardown: clear protection (a multi-primary cluster is protected whatever was requested),
    terminate, and poll to a terminal state; any failure raises."""
    emr = ctx.client("emr")
    if _state(ctx, cluster_id) in TERMINAL_STATES:
        return _state(ctx, cluster_id)
    emr.set_termination_protection(JobFlowIds=[cluster_id], TerminationProtected=False)
    emr.terminate_job_flows(JobFlowIds=[cluster_id])
    return _poll(lambda: _state(ctx, cluster_id), lambda s: s in TERMINAL_STATES,
                 timeout_s=max(0.0, _cleanup_deadline(teardown_deadline) - time.monotonic()), interval_s=2.0,
                 description=f"cluster {cluster_id} reaches a terminal state")


def _launch(ctx, params, teardown_deadline) -> str:
    """RunJobFlow, retrying only the instance-profile propagation refusal and throttling, and
    register the terminate BEFORE the id is used anywhere."""
    from botocore.exceptions import ClientError

    emr = ctx.client("emr")
    deadline = time.monotonic() + 180.0
    while True:
        try:
            cluster_id = emr.run_job_flow(**params)["JobFlowId"]
            break
        except ClientError as exc:
            msg = str(exc).lower()
            transient = "invalid instanceprofile" in msg or "throttl" in msg or "rate exceeded" in msg
            if not transient or time.monotonic() > deadline:
                raise
            time.sleep(2.0)
    ctx.on_cleanup(lambda: _terminate(ctx, cluster_id, teardown_deadline))
    return cluster_id


def _rejection(ctx, params, teardown_deadline, *, retry_profile=True) -> tuple[str, str]:
    """The (code, message) RunJobFlow raises for params. A cluster that is wrongly ACCEPTED is
    torn down.

    retry_profile=False when the instance profile IS the thing under test: then its refusal is
    the answer, not a propagation race to wait out.
    """
    from botocore.exceptions import ClientError

    emr = ctx.client("emr")
    deadline = time.monotonic() + 180.0
    while True:
        try:
            cluster_id = emr.run_job_flow(**params)["JobFlowId"]
        except ClientError as exc:
            msg = str(exc).lower()
            transient = "throttl" in msg or (retry_profile and "invalid instanceprofile" in msg)
            if transient and time.monotonic() < deadline:
                time.sleep(2.0)
                continue
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        ctx.on_cleanup(lambda: _terminate(ctx, cluster_id, teardown_deadline))
        raise AssertionError(
            f"RunJobFlow accepted the request (cluster {cluster_id}); real AWS rejects it"
        )


def _delete_emr_default_security_groups(ctx, vpc_id, teardown_deadline, interval_s=2.0):
    """Delete the ElasticMapReduce-* groups EMR creates (and never deletes) in the VPC.

    They reference each other, so rules are revoked first; groups held by ENIs are retried.
    """
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    deadline = _cleanup_deadline(teardown_deadline)
    while True:
        groups = ec2.describe_security_groups(
            Filters=[
                {"Name": "vpc-id", "Values": [vpc_id]},
                {"Name": "group-name", "Values": ["ElasticMapReduce-*"]},
            ]
        )["SecurityGroups"]
        if not groups:
            return
        for group in groups:
            for key, revoke in (
                ("IpPermissions", ec2.revoke_security_group_ingress),
                ("IpPermissionsEgress", ec2.revoke_security_group_egress),
            ):
                refs = [perm for perm in group.get(key, []) if perm.get("UserIdGroupPairs")]
                if refs:
                    try:
                        revoke(GroupId=group["GroupId"], IpPermissions=refs)
                    except ClientError as e:
                        if e.response["Error"]["Code"] not in ("InvalidGroup.NotFound",
                                                               "InvalidPermission.NotFound"):
                            raise
        pending = []
        for group in groups:
            try:
                ec2.delete_security_group(GroupId=group["GroupId"])
            except ClientError as e:
                code = e.response["Error"]["Code"]
                if code == "InvalidGroup.NotFound":
                    continue
                if code != "DependencyViolation" or time.monotonic() >= deadline:
                    raise
                pending.append(group["GroupId"])
        if not pending:
            return
        time.sleep(interval_s)  # an ENI of a terminating instance still holds the group


def _delete_when_free(ctx, fn, gone: str, teardown_deadline) -> None:
    """A subnet or VPC delete, retried every 2 s on DependencyViolation to the shared cleanup deadline
    while cluster interfaces drain. Only the not-found code `gone` counts as deleted; else raises."""
    from botocore.exceptions import ClientError

    deadline = _cleanup_deadline(teardown_deadline)
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
            time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""service-role-without-placement-group-policy-rejected."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "service-role-without-placement-group-policy-rejected"
GROUP = "permission-chain"
SERVICES = ['ec2', 'emr', 'iam']


@tags("axis:rejection", "cap:c4", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A service role lacking the placement-group policy ends the cluster in VALIDATION_ERROR with
    no EC2 capacity or placement group ever created; the same role, once the policy is attached,
    launches. EMR must be allowed to create the spread placement group the request names.
    """
    emr, ec2, iam = ctx.client("emr"), ctx.client("ec2"), ctx.client("iam")
    service_role = _service_role(ctx)
    weak_role = _service_role(ctx, policies=(SERVICE_POLICY,))
    profile = _instance_profile(ctx)
    subnet_id, _az = _subnet(ctx)

    # Positive control FIRST, with roles minted at the same moment as the broken input: EMR getting
    # this cluster to launched EC2 capacity proves the fresh IAM principals have propagated, so a
    # VALIDATION_ERROR below is about the one broken reference and not an IAM race -- the transient
    # and the fault share one observable, so the ordering is the barrier.
    control_id = _launch(ctx, _params(ctx, service_role, profile, subnet_id))
    got = _launched_or_failed(ctx, control_id)
    assert got[0] == "launched", f"control cluster {control_id} never launched capacity: {got!r}"
    assert _terminate(ctx, control_id) == "TERMINATED", f"control {control_id} did not terminate"

    bad_id = _launch(ctx, _params(ctx, weak_role, profile, subnet_id))
    final = _poll(lambda: _state(ctx, bad_id), lambda s: s in TERMINAL_STATES,
                  timeout_s=600.0, interval_s=5.0, description=f"{bad_id} ends")
    reason = emr.describe_cluster(ClusterId=bad_id)["Cluster"]["Status"].get("StateChangeReason") or {}
    assert (final, reason.get("Code")) == ("TERMINATED_WITH_ERRORS", "VALIDATION_ERROR"), (
        f"a service role without the placement-group policy should end TERMINATED_WITH_ERRORS / "
        f"VALIDATION_ERROR, got {final!r} / {reason!r}"
    )
    assert _launched_ec2_ids(ctx, bad_id) == [], f"{bad_id} must not have launched any EC2 capacity"
    pgs = ec2.describe_placement_groups(Filters=[
        {"Name": "tag:aws:elasticmapreduce:job-flow-id", "Values": [bad_id]}])["PlacementGroups"]
    assert pgs == [], f"no placement group may exist for the refused cluster, got {pgs!r}"

    # Repair the one broken thing on the SAME role and relaunch. Attachment propagation is bounded
    # by retrying only this exact refusal.
    iam.attach_role_policy(RoleName=weak_role, PolicyArn=PLACEMENT_POLICY)
    ctx.on_cleanup(lambda: _retry_iam_delete(
        lambda: iam.detach_role_policy(RoleName=weak_role, PolicyArn=PLACEMENT_POLICY)))
    outcome = None
    for _attempt in range(4):
        fixed_id = _launch(ctx, _params(ctx, weak_role, profile, subnet_id))
        outcome = _launched_or_failed(ctx, fixed_id)
        if outcome[0] == "launched":
            break
        if "placement group" not in str(outcome[1].get("Message", "")).lower():
            break
    assert outcome[0] == "launched", (
        f"with the placement-group policy attached the cluster should launch, got {outcome!r}"
    )


# ===== helpers =====
# Shared by every check of the multi-primary EMR cluster scenario; each check file is
# self-contained, so each carries its own copy.

INSTANCE_TYPE = "m7g.xlarge"
RELEASE_LABEL = "emr-6.15.0"
TERMINAL_STATES = {"TERMINATED", "TERMINATED_WITH_ERRORS"}
#: Teardown bound on a terminating cluster reaching a terminal state (minutes on AWS), sized so
#: it, the security-group delete and the network delete after it fit the cleanup budget.
_TERMINATE_S = 540.0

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
# the separate placement-group policy the check attaches: the legacy policy alone does not
# let EMR create the spread placement group a multi-primary cluster asks for.
SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonElasticMapReduceRole"
PLACEMENT_POLICY = "arn:aws:iam::aws:policy/AmazonElasticMapReducePlacementGroupPolicy"
EC2_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonElasticMapReduceforEC2Role"

# Tags at creation propagate to the EC2 instances EMR launches, so a leftover can be found by tag.
MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-scn"},
]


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


def _error_code(fn) -> str:
    """The AWS error code fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _retry_iam_delete(fn, attempts=8, delay_s=10.0) -> None:
    """An IAM delete, retrying DeleteConflict: IAM can still see a profile in use just after the
    cluster terminated. Raises when the resource is not actually gone."""
    for i in range(attempts):
        try:
            fn()
            return
        except Exception as exc:  # noqa: BLE001 - teardown
            if "NoSuchEntity" in str(exc):
                return
            if "DeleteConflict" not in str(exc) or i == attempts - 1:
                raise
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


# One delete window shared by a run's subnet and VPC teardowns; with the cluster terminate and
# the security-group delete before them it stays inside the suite's 900 s cleanup budget.
_NET_TEARDOWN_S = 50.0


def _net_delete(fn, gone: str, deadline: list) -> None:
    """Teardown: done on success or ``gone``; DependencyViolation is retried every 2 s to the
    run's shared ``deadline`` (set by its first call); anything else raises."""
    from botocore.exceptions import ClientError

    if not deadline:
        deadline.append(time.monotonic() + _NET_TEARDOWN_S)
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline[0]:
                raise
        time.sleep(2.0)


def _delete_endpoint(ec2, endpoint_id: str) -> None:
    """DeleteVpcEndpoints reports a refusal in Unsuccessful: not-found is done, anything else raises."""
    resp = ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    bad = [u for u in resp.get("Unsuccessful", [])
           if u["Error"]["Code"] != "InvalidVpcEndpointId.NotFound"]
    if bad:
        raise RuntimeError(f"delete_vpc_endpoints({endpoint_id}) failed: {bad!r}")


def _subnet(ctx) -> tuple[str, str]:
    """A private subnet (no internet gateway, S3 gateway endpoint) of the check's own VPC, in an AZ
    offering INSTANCE_TYPE: (id, AZ). LIFO teardown: clusters, EMR security groups, then the network.
    """
    ec2 = ctx.client("ec2")
    offered = sorted({
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    })
    assert offered, f"no AZ in {ctx.region} offers {INSTANCE_TYPE}"
    spec = lambda kind: [{"ResourceType": kind, "Tags": MANAGED_TAGS}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock="10.70.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    deadline: list = []
    ctx.on_cleanup(lambda: _net_delete(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound",
                                       deadline))
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    table = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc]}, {"Name": "association.main", "Values": ["true"]},
    ])["RouteTables"][0]["RouteTableId"]
    endpoint = ec2.create_vpc_endpoint(
        VpcId=vpc, ServiceName=f"com.amazonaws.{ctx.region}.s3", RouteTableIds=[table],
        TagSpecifications=spec("vpc-endpoint"))["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: _delete_endpoint(ec2, endpoint))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.70.1.0/24", AvailabilityZone=offered[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _net_delete(lambda: ec2.delete_subnet(SubnetId=subnet),
                                       "InvalidSubnetID.NotFound", deadline))
    ctx.on_cleanup(lambda: _drop_emr_security_groups(ctx, vpc))
    return subnet, offered[0]


def _drop_emr_security_groups(ctx, vpc_id: str) -> None:
    """Revoke the cross-references, then delete every non-default group in the VPC (EMR's
    managed primary and core groups), retrying DependencyViolation while terminated instances'
    ENIs drain. Raises if any survive."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")

    def groups():
        return [g for g in ec2.describe_security_groups(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["SecurityGroups"]
            if g["GroupName"] != "default"]

    for g in groups():
        if g.get("IpPermissions"):
            ec2.revoke_security_group_ingress(GroupId=g["GroupId"], IpPermissions=g["IpPermissions"])
        if g.get("IpPermissionsEgress"):
            ec2.revoke_security_group_egress(GroupId=g["GroupId"],
                                             IpPermissions=g["IpPermissionsEgress"])
    deadline = time.monotonic() + 300.0
    while True:
        for g in groups():
            try:
                ec2.delete_security_group(GroupId=g["GroupId"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "DependencyViolation":
                    raise
        left = sorted(g["GroupName"] for g in groups())
        if not left:
            return
        if time.monotonic() > deadline:
            raise RuntimeError(f"EMR security groups {left!r} survived in {vpc_id}")
        time.sleep(2.0)


def _params(ctx, service_role, profile, subnet_id, *, masters=3, cores=1):
    """The cluster shape as RunJobFlow arguments: 3 primary + 1 core m7g.xlarge,
    a SPREAD placement group for the primaries, keep-alive, protection requested OFF."""
    groups = [{"Name": "Master", "InstanceRole": "MASTER", "InstanceType": INSTANCE_TYPE,
               "InstanceCount": masters}]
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


def _terminate(ctx, cluster_id: str) -> str:
    """Clear protection (a multi-primary cluster is protected whatever was requested), terminate,
    poll to a terminal state. Raises if any step cannot be completed."""
    emr = ctx.client("emr")
    emr.set_termination_protection(JobFlowIds=[cluster_id], TerminationProtected=False)
    emr.terminate_job_flows(JobFlowIds=[cluster_id])
    return _poll(lambda: _state(ctx, cluster_id), lambda s: s in TERMINAL_STATES,
                 timeout_s=_TERMINATE_S, interval_s=2.0,
                 description=f"cluster {cluster_id} reaches a terminal state")


def _launch(ctx, params) -> str:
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
    ctx.on_cleanup(lambda: _terminate(ctx, cluster_id))
    return cluster_id


def _rejected_code(ctx, params, *, retry_profile=True) -> str:
    """The code RunJobFlow raises for params. A cluster that is wrongly ACCEPTED is torn down.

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
            return exc.response["Error"]["Code"]
        ctx.on_cleanup(lambda: _terminate(ctx, cluster_id))
        raise AssertionError(
            f"RunJobFlow accepted the request (cluster {cluster_id}); real AWS rejects it"
        )


def _groups_by_type(ctx, cluster_id: str) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for g in ctx.client("emr").list_instance_groups(ClusterId=cluster_id)["InstanceGroups"]:
        out.setdefault(g["InstanceGroupType"], []).append(g)
    return out


def _launched_ec2_ids(ctx, cluster_id: str) -> list[str]:
    """EC2 instance ids EMR reports for the cluster, i.e. proof it got past validation."""
    ins = ctx.client("emr").list_instances(ClusterId=cluster_id)["Instances"]
    return sorted(i["Ec2InstanceId"] for i in ins if i.get("Ec2InstanceId"))


def _launched_or_failed(ctx, cluster_id: str):
    """Poll until EMR launched an EC2 instance for the cluster, or the cluster ended. Returns
    ("launched", ids) or (state, StateChangeReason)."""

    def probe():
        cl = ctx.client("emr").describe_cluster(ClusterId=cluster_id)["Cluster"]
        if cl["Status"]["State"] in TERMINAL_STATES:
            return (cl["Status"]["State"], cl["Status"].get("StateChangeReason") or {})
        ids = _launched_ec2_ids(ctx, cluster_id)
        return ("launched", ids) if ids else None

    return _poll(probe, lambda r: r is not None, timeout_s=600.0, interval_s=10.0,
                 description=f"cluster {cluster_id} launches EC2 capacity or ends")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

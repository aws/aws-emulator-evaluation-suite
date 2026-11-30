"""unknown-service-role-cluster-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unknown-service-role-cluster-rejected"
GROUP = "reference-resolution"
SERVICES = ['ec2', 'emr', 'iam']


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A cluster naming a service role that does not exist is accepted, then ends in
    VALIDATION_ERROR with no EC2 capacity; the control with a real role launches capacity."""
    emr = ctx.client("emr")
    service_role = _service_role(ctx)
    profile = _instance_profile(ctx)
    net = _private_network(ctx)

    # Positive control FIRST, with roles minted at the same moment as the broken input: EMR getting
    # this cluster to launched EC2 capacity proves the fresh IAM principals have propagated, so a
    # VALIDATION_ERROR below is about the one broken reference and not an IAM race -- the transient
    # and the fault share one observable, so the ordering is the barrier.
    control_id = _launch(ctx, _params(ctx, service_role, profile, net))
    got = _launched_or_failed(ctx, control_id)
    assert got[0] == "launched", f"control cluster {control_id} never launched capacity: {got!r}"
    assert _terminate(ctx, control_id) == "TERMINATED", f"control {control_id} did not terminate"

    missing = ctx.unique_name("sim2real-scn-emr-norole-")
    bad_id = _launch(ctx, _params(ctx, missing, profile, net))
    final = _poll(lambda: _state(ctx, bad_id), lambda s: s in TERMINAL_STATES,
                  timeout_s=600.0, interval_s=5.0, description=f"{bad_id} ends")
    reason = emr.describe_cluster(ClusterId=bad_id)["Cluster"]["Status"].get("StateChangeReason") or {}
    assert (final, reason.get("Code")) == ("TERMINATED_WITH_ERRORS", "VALIDATION_ERROR"), (
        f"an unknown service role should end TERMINATED_WITH_ERRORS / VALIDATION_ERROR, got "
        f"{final!r} / {reason!r}"
    )
    assert _launched_ec2_ids(ctx, bad_id) == [], f"{bad_id} must not have launched any EC2 capacity"


# ===== helpers =====
# Shared by every check of the multi-primary EMR cluster scenario; each check file is
# self-contained, so each carries its own copy.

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


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry(undo, not_found: str, retry_on: str = "DeleteConflict", budget_s: float = 600.0):
    """A cleanup retrying ``retry_on`` while a dependency drains; any other failure raises."""

    def run_undo() -> None:
        deadline = time.monotonic() + budget_s
        while True:
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == not_found:
                    return
                if code != retry_on or time.monotonic() > deadline:
                    raise
            time.sleep(10.0)

    return run_undo


def _service_role(ctx, *, policies=(SERVICE_POLICY, PLACEMENT_POLICY)) -> str:
    """An EMR service role under a unique name, teardown registered right after each create."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-emr-svc-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_EMR_TRUST, Tags=MANAGED_TAGS)
    ctx.on_cleanup(_retry(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for arn in policies:
        iam.attach_role_policy(RoleName=name, PolicyArn=arn)
        ctx.on_cleanup(_teardown(lambda a=arn: iam.detach_role_policy(RoleName=name, PolicyArn=a),
                                 "NoSuchEntity"))
    return name


def _instance_profile(ctx) -> str:
    """The EC2 role plus an instance profile of the same name (RunJobFlow's JobFlowRole is a
    PROFILE name). LIFO teardown yields the only order IAM accepts."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-emr-ec2-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_EC2_TRUST, Tags=MANAGED_TAGS)
    ctx.on_cleanup(_retry(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=EC2_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=EC2_POLICY),
                             "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=MANAGED_TAGS)
    ctx.on_cleanup(_retry(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                          "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=name, RoleName=name), "NoSuchEntity"))
    return name


def _private_network(ctx) -> dict:
    """A VPC with no internet gateway, an S3 gateway endpoint on its route table (RunJobFlow
    refuses a subnet with no route to any external source at all), one subnet in an AZ offering
    INSTANCE_TYPE, and the three EMR managed security groups, so EMR creates none of its own and
    nothing here is reachable from the internet.
    """
    ec2 = ctx.client("ec2")
    spec = lambda kind: [{"ResourceType": kind, "Tags": MANAGED_TAGS}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_retry(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound",
                          "DependencyViolation"))
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    route_table = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc]}, {"Name": "association.main", "Values": ["true"]},
    ])["RouteTables"][0]["RouteTableId"]
    endpoint = ec2.create_vpc_endpoint(
        VpcId=vpc, ServiceName=f"com.amazonaws.{ctx.region}.s3", RouteTableIds=[route_table],
        TagSpecifications=spec("vpc-endpoint"))["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: _delete_vpc_endpoint(ec2, endpoint))
    offered = sorted({
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    })
    assert offered, f"no AZ in {ctx.region} offers {INSTANCE_TYPE}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.62.1.0/24", AvailabilityZone=offered[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_retry(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound",
                          "DependencyViolation"))
    groups = {}
    for role in ("master", "core", "service"):
        groups[role] = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-scn-emr-{role}-"), VpcId=vpc,
            Description=f"EMR managed security group for {role}",
            TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _drop_security_groups(ec2, list(groups.values())))
    # A cluster in a private subnet reaches the EMR service over this one port; EMR adds every
    # other cross-group rule itself once the cluster launches.
    ec2.authorize_security_group_ingress(
        GroupId=groups["service"], IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 9443, "ToPort": 9443,
            "UserIdGroupPairs": [{"GroupId": groups["master"]}],
        }])
    return {"subnet": subnet, **groups}


def _delete_vpc_endpoint(ec2, endpoint_id: str, *, budget_s: float = 300.0) -> None:
    """DeleteVpcEndpoints reports a failed delete in ``Unsuccessful``, not an exception: translate
    not-found into a return and anything else into a raise, retrying while it is still in use."""
    deadline = time.monotonic() + budget_s
    while True:
        resp = ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
        bad = [u for u in resp.get("Unsuccessful", [])
               if u["Error"]["Code"] != "InvalidVpcEndpointId.NotFound"]
        if not bad:
            return
        if time.monotonic() > deadline:
            raise RuntimeError(f"delete_vpc_endpoints({endpoint_id}) failed: {bad!r}")
        time.sleep(10.0)


def _drop_security_groups(ec2, group_ids: list[str]) -> None:
    """Revoke the cross-references EMR adds between the groups, then delete each one."""
    live = ec2.describe_security_groups(
        Filters=[{"Name": "group-id", "Values": group_ids}])["SecurityGroups"]
    for g in live:
        if g.get("IpPermissions"):
            ec2.revoke_security_group_ingress(GroupId=g["GroupId"], IpPermissions=g["IpPermissions"])
        refs = [p for p in g.get("IpPermissionsEgress") or [] if p.get("UserIdGroupPairs")]
        if refs:
            ec2.revoke_security_group_egress(GroupId=g["GroupId"], IpPermissions=refs)
    for g in live:
        _retry(lambda gid=g["GroupId"]: ec2.delete_security_group(GroupId=gid),
               "InvalidGroup.NotFound", "DependencyViolation")()


def _params(ctx, service_role, profile, net, *, masters=3, cores=1):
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
            "Ec2SubnetId": net["subnet"],
            "EmrManagedMasterSecurityGroup": net["master"],
            "EmrManagedSlaveSecurityGroup": net["core"],
            "ServiceAccessSecurityGroup": net["service"],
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
    and poll to a terminal state; a no-op once the cluster is already there. The bound leaves the
    security-group and network deletes after it room in the 900 s cleanup budget."""
    emr = ctx.client("emr")
    if _state(ctx, cluster_id) not in TERMINAL_STATES:
        emr.set_termination_protection(JobFlowIds=[cluster_id], TerminationProtected=False)
        emr.terminate_job_flows(JobFlowIds=[cluster_id])
    return _poll(lambda: _state(ctx, cluster_id), lambda s: s in TERMINAL_STATES,
                 timeout_s=540.0, interval_s=2.0,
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

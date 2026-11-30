"""core-fleet-six-instance-types-rejected."""

from __future__ import annotations

import copy
import json
import time

from behavioral_harness import tags

CHECK = "core-fleet-six-instance-types-rejected"
GROUP = "instance-fleet-validation"
SERVICES = ['emr']


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunJobFlow rejects a CORE fleet listing six instance types with the exact message AWS
    gives (the limit without an allocation strategy is five) and creates no cluster; the same
    fleet with five types is accepted and lists all five.
    """
    emr = ctx.client("emr")
    base = _base(ctx)
    control_id = _launch(ctx, base)
    assert _state(ctx, control_id) not in TERMINAL_STATES, (
        f"positive control: the unmodified request should be accepted and starting, got {_state(ctx, control_id)!r}"
    )
    bad = copy.deepcopy(base)
    bad["Name"] = ctx.unique_name("sim2real-scn-emr-neg-")
    bad["Instances"]["InstanceFleets"][1] = _fleet("CoreInstanceFleet", "CORE", *SIX_TYPES)
    code, message = _rejection(ctx, bad)
    expected = (
        f"The number of instance types in the instance fleet: CoreInstanceFleet exceeded the "
        f"max value ({len(SIX_TYPES) - 1}). Revise the configuration and resubmit."
    )
    assert (code, message) == ("ValidationException", expected), (
        f"expected ValidationException {expected!r}, got {code!r} {message!r}"
    )
    named = [c["Id"] for c in emr.list_clusters(
        ClusterStates=["STARTING", "BOOTSTRAPPING", "RUNNING", "WAITING"])["Clusters"]
        if c["Name"] == bad["Name"]]
    assert named == [], f"the refused request must create no cluster, found {named!r}"

    five = copy.deepcopy(base)
    five["Name"] = ctx.unique_name("sim2real-scn-emr-five-")
    five["Instances"]["InstanceFleets"][1] = _fleet("CoreInstanceFleet", "CORE", *SIX_TYPES[:5])
    five_id = _launch(ctx, five)
    specs = [s["InstanceType"] for s in _fleets_by_type(ctx, five_id)["CORE"][0]["InstanceTypeSpecifications"]]
    assert sorted(specs) == sorted(SIX_TYPES[:5]), f"the five-type fleet should list all five, got {specs!r}"


# ===== helpers =====

INSTANCE_TYPE = "m5.2xlarge"
RELEASE_LABEL = "emr-5.36.1"
TERMINAL_STATES = {"TERMINATED", "TERMINATED_WITH_ERRORS"}

APPLICATIONS = ("Spark", "Zeppelin", "Hadoop", "Pig")
#: Six instance types EMR offers on emr-5.36.1 in every region: one past the five-type fleet limit.
SIX_TYPES = ("m5.2xlarge", "m5.4xlarge", "m5a.2xlarge", "m4.2xlarge", "r5.2xlarge", "c5.4xlarge")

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
SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonElasticMapReduceRole"
EC2_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonElasticMapReduceforEC2Role"

# Tags at creation propagate to the EC2 instances EMR launches, so cleanup can find them.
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


def _retry_iam_delete(fn, attempts=8, delay_s=10.0) -> None:
    """An IAM delete, retrying DeleteConflict: IAM can still see a profile in use just after the
    cluster terminated. Bounded; the last failure raises rather than being swallowed."""
    for i in range(attempts):
        try:
            fn()
            return
        except Exception as exc:  # noqa: BLE001 - teardown classification only
            if "NoSuchEntity" in str(exc):
                return
            if "DeleteConflict" not in str(exc) or i == attempts - 1:
                raise RuntimeError(f"IAM delete failed: {exc}") from exc
            time.sleep(delay_s)


def _retry_ec2_delete(fn, not_found: str, timeout_s=600.0, interval_s=10.0) -> None:
    """An EC2 network delete, retrying DependencyViolation while a terminated cluster's ENIs
    drain. Bounded; not-found means gone and every other failure raises."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)


def _service_role(ctx) -> str:
    """An EMR service role under a unique name, teardown registered right after each create."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-emr-svc-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_EMR_TRUST)
    ctx.on_cleanup(lambda: _retry_iam_delete(lambda: iam.delete_role(RoleName=name)))
    iam.attach_role_policy(RoleName=name, PolicyArn=SERVICE_POLICY)
    ctx.on_cleanup(lambda: _retry_iam_delete(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=SERVICE_POLICY)))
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


def _subnet(ctx) -> tuple[str, str]:
    """A private subnet of a VPC this check creates, in an AZ that offers INSTANCE_TYPE:
    (subnet id, vpc id). No internet gateway is attached, so nothing the cluster launches is
    reachable from outside."""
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
    ctx.on_cleanup(lambda: _retry_ec2_delete(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                             "InvalidVpcID.NotFound"))
    ctx.on_cleanup(lambda: _delete_emr_default_security_groups(ctx, vpc_id))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.62.1.0/24", AvailabilityZone=offered[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": MANAGED_TAGS}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_ec2_delete(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                             "InvalidSubnetID.NotFound"))
    return subnet_id, vpc_id


def _fleet(name: str, role: str, *types: str) -> dict:
    return {"Name": name, "InstanceFleetType": role, "TargetOnDemandCapacity": 1,
            "TargetSpotCapacity": 0,
            "InstanceTypeConfigs": [{"InstanceType": t} for t in (types or (INSTANCE_TYPE,))]}


def _params(ctx, service_role, profile, subnet_id) -> dict:
    """The cluster shape as RunJobFlow arguments: emr-5.36.1, one m5.2xlarge on-demand unit in
    each of a primary and a CORE instance fleet, keep-alive, protection requested OFF."""
    return {
        "Name": ctx.unique_name("sim2real-scn-emr-spark-"),
        "ReleaseLabel": RELEASE_LABEL,
        "Applications": [{"Name": n} for n in APPLICATIONS],
        "Instances": {
            "InstanceFleets": [_fleet("MasterInstanceFleet", "MASTER"),
                               _fleet("CoreInstanceFleet", "CORE")],
            "Ec2SubnetIds": [subnet_id],
            "KeepJobFlowAliveWhenNoSteps": True,
            "TerminationProtected": False,
        },
        "JobFlowRole": profile,
        "ServiceRole": service_role,
        "VisibleToAllUsers": True,
        "Tags": MANAGED_TAGS,
        # Cost net: an abandoned keep-alive cluster self-terminates once idle.
        "AutoTerminationPolicy": {"IdleTimeout": 900},
    }


def _base(ctx) -> dict:
    """Roles, profile and a private subnet minted for this check, returned as RunJobFlow params."""
    subnet_id, _vpc_id = _subnet(ctx)
    return _params(ctx, _service_role(ctx), _instance_profile(ctx), subnet_id)


def _state(ctx, cluster_id: str) -> str:
    return ctx.client("emr").describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"]


def _terminate(ctx, cluster_id: str) -> str:
    """Clear protection, terminate, poll to a terminal state. Raises if any step fails."""
    emr = ctx.client("emr")
    if _state(ctx, cluster_id) in TERMINAL_STATES:
        return _state(ctx, cluster_id)
    emr.set_termination_protection(JobFlowIds=[cluster_id], TerminationProtected=False)
    emr.terminate_job_flows(JobFlowIds=[cluster_id])
    return _poll(lambda: _state(ctx, cluster_id), lambda s: s in TERMINAL_STATES,
                 timeout_s=870.0, interval_s=10.0,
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


def _rejection(ctx, params) -> tuple[str, str]:
    """The (code, message) RunJobFlow raises for params. A cluster that is wrongly ACCEPTED is
    torn down."""
    from botocore.exceptions import ClientError

    emr = ctx.client("emr")
    deadline = time.monotonic() + 180.0
    while True:
        try:
            cluster_id = emr.run_job_flow(**params)["JobFlowId"]
        except ClientError as exc:
            msg = str(exc).lower()
            transient = "throttl" in msg or "invalid instanceprofile" in msg
            if transient and time.monotonic() < deadline:
                time.sleep(2.0)
                continue
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        ctx.on_cleanup(lambda: _terminate(ctx, cluster_id))
        raise AssertionError(
            f"RunJobFlow accepted the request (cluster {cluster_id}); real AWS rejects it"
        )


def _fleets_by_type(ctx, cluster_id: str) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for f in ctx.client("emr").list_instance_fleets(ClusterId=cluster_id)["InstanceFleets"]:
        out.setdefault(f["InstanceFleetType"], []).append(f)
    return out


def _delete_emr_default_security_groups(ctx, vpc_id, timeout_s=900.0, interval_s=15.0):
    """Delete the ElasticMapReduce-* groups EMR creates (and never deletes) in the VPC.

    They reference each other, so rules are revoked first; groups held by ENIs are retried.
    """
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    deadline = time.monotonic() + timeout_s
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

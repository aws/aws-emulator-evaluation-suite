"""run-job-flow-role-without-instance-profile-rejected-until-profile-added."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-job-flow-role-without-instance-profile-rejected-until-profile-added"
GROUP = "reference-resolution"
SERVICES = ["ec2", "emr", "iam"]

INSTANCE_TYPE = "m5.xlarge"
RELEASE_LABEL = "emr-6.15.0"
TERMINAL_STATES = ("TERMINATED", "TERMINATED_WITH_ERRORS")
MANAGED_TAGS = [{"Key": "sim2real", "Value": CHECK}]
SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonElasticMapReduceRole"
EC2_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonElasticMapReduceforEC2Role"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """RunJobFlow with a JobFlowRole naming an existing EC2 role that has no instance profile is
    refused ValidationException, and no cluster appears; adding an instance profile of that name
    holding the role makes the identical request launch a cluster that reports that profile."""
    emr = ctx.client("emr")
    service_role = _role(ctx, "sim2real-scn-emr-svc-", "elasticmapreduce.amazonaws.com",
                         SERVICE_POLICY)
    ec2_role = _role(ctx, "sim2real-scn-emr-ec2-", "ec2.amazonaws.com", EC2_POLICY)
    params = _params(ctx, service_role, ec2_role, _private_network(ctx))
    since = time.time() - 60

    got = _refused(ctx, emr, params)
    expected = ("ValidationException", f"Invalid InstanceProfile: {ec2_role}.")
    assert got == expected, f"JobFlowRole naming a bare role: expected {expected!r}, got {got!r}"
    stray = [c["Id"] for page in emr.get_paginator("list_clusters").paginate(CreatedAfter=since)
             for c in page["Clusters"] if c["Name"] == params["Name"]]
    assert stray == [], f"the refused RunJobFlow left clusters {stray!r}"

    _instance_profile(ctx, ec2_role)
    cluster_id = _launch(ctx, params)
    attrs = emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Ec2InstanceAttributes"]
    assert attrs["IamInstanceProfile"] == ec2_role, (
        f"the accepted cluster reports IamInstanceProfile {attrs.get('IamInstanceProfile')!r}, "
        f"expected {ec2_role!r}"
    )


def _refused(ctx, emr, params: dict):
    """(code, message) of the RunJobFlow refusal; a wrongly accepted cluster is terminated."""
    try:
        cluster_id = emr.run_job_flow(**params)["JobFlowId"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    ctx.on_cleanup(lambda: _terminate(emr, cluster_id))
    raise AssertionError(f"RunJobFlow accepted the request ({cluster_id}); it must be refused")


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


def _retry(undo, not_found: str, retry_on: str, budget_s: float = 600.0):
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
            time.sleep(10)

    return run_undo


def _role(ctx, prefix: str, principal: str, policy: str) -> str:
    """A role trusted by ``principal`` with ``policy`` attached; teardown registered per step."""
    iam = ctx.client("iam")
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=MANAGED_TAGS)
    ctx.on_cleanup(_retry(lambda: iam.delete_role(RoleName=name), "NoSuchEntity", "DeleteConflict"))
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy),
                             "NoSuchEntity"))
    return name


def _instance_profile(ctx, role: str) -> None:
    """An instance profile named after ``role`` and holding it; LIFO teardown is IAM's order."""
    iam = ctx.client("iam")
    iam.create_instance_profile(InstanceProfileName=role, Tags=MANAGED_TAGS)
    ctx.on_cleanup(_retry(lambda: iam.delete_instance_profile(InstanceProfileName=role),
                          "NoSuchEntity", "DeleteConflict"))
    iam.add_role_to_instance_profile(InstanceProfileName=role, RoleName=role)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=role, RoleName=role), "NoSuchEntity"))


def _private_network(ctx) -> dict:
    """A VPC with no internet gateway, one subnet in a zone offering INSTANCE_TYPE, and the three
    EMR managed security groups, so EMR creates none of its own."""
    ec2 = ctx.client("ec2")
    spec = lambda kind: [{"ResourceType": kind, "Tags": MANAGED_TAGS}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_retry(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound",
                          "DependencyViolation"))
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    zones = sorted(o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}])["InstanceTypeOfferings"])
    assert zones, f"no zone in {ctx.region} offers {INSTANCE_TYPE}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_retry(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound",
                          "DependencyViolation"))
    groups = {}
    for role in ("primary", "core", "service"):
        groups[role] = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-scn-emr-{role}-"), VpcId=vpc,
            Description=f"EMR managed security group for {role}",
            TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _drop_security_groups(ec2, list(groups.values())))
    return {"subnet": subnet, **groups}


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


def _params(ctx, service_role: str, profile: str, net: dict) -> dict:
    """One primary node, no core, in the private subnet with the check's own security groups."""
    return {
        "Name": ctx.unique_name("sim2real-scn-emr-prof-"),
        "ReleaseLabel": RELEASE_LABEL,
        "Instances": {
            "InstanceGroups": [{"Name": "Primary", "InstanceRole": "MASTER",
                                "InstanceType": INSTANCE_TYPE, "InstanceCount": 1}],
            "Ec2SubnetId": net["subnet"],
            "EmrManagedMasterSecurityGroup": net["primary"],
            "EmrManagedSlaveSecurityGroup": net["core"],
            "ServiceAccessSecurityGroup": net["service"],
            "KeepJobFlowAliveWhenNoSteps": False,
            "TerminationProtected": False,
        },
        "Applications": [{"Name": "Hadoop"}],
        "JobFlowRole": profile,
        "ServiceRole": service_role,
        "VisibleToAllUsers": True,
        "Tags": MANAGED_TAGS,
    }


def _launch(ctx, params: dict) -> str:
    """RunJobFlow, retrying only while the new instance profile propagates; the terminate is
    registered before the id is used."""
    emr = ctx.client("emr")
    deadline = time.monotonic() + 180.0
    while True:
        try:
            cluster_id = emr.run_job_flow(**params)["JobFlowId"]
            break
        except ClientError as exc:
            if ("Invalid InstanceProfile" not in exc.response["Error"].get("Message", "")
                    or time.monotonic() > deadline):
                raise
            time.sleep(2.0)
    ctx.on_cleanup(lambda: _terminate(emr, cluster_id))
    return cluster_id


def _terminate(emr, cluster_id: str) -> None:
    """Terminate the cluster and wait for a terminal state; raises if it never gets there. The
    bound leaves the security-group and network deletes after it room in the 900 s cleanup budget."""
    emr.terminate_job_flows(JobFlowIds=[cluster_id])
    deadline = time.monotonic() + 540.0
    while emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"] \
            not in TERMINAL_STATES:
        if time.monotonic() > deadline:
            raise RuntimeError(f"cluster {cluster_id} did not terminate within 540s")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

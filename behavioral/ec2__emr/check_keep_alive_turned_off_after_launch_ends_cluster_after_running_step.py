"""keep-alive-turned-off-after-launch-ends-cluster-after-running-step."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "keep-alive-turned-off-after-launch-ends-cluster-after-running-step"
GROUP = "cluster-lifecycle"
SERVICES = ["ec2", "emr"]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A keep-alive cluster waits after a finished step; once SetKeepJobFlowAliveWhenNoSteps turns
    keep-alive off it ends after its running step, ALL_STEPS_COMPLETED, and EC2 terminates its node.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-plan-longrunning-transient.html
    """
    emr, ec2 = ctx.client("emr"), ctx.client("ec2")
    service, profile = _roles(ctx)
    subnet_id, _ = _private_subnet(ctx)
    cluster_id = _launch(ctx, _cluster_request(ctx, service, profile, subnet_id, [("MASTER", 1)]))
    cluster = _until_waiting(ctx, cluster_id)
    assert cluster["AutoTerminate"] is False, f"keep-alive should read AutoTerminate False, got {cluster!r}"
    node = _running_ids(emr, cluster_id, "MASTER")
    assert len(node) == 1, f"expected one running primary, got {node!r}"

    first = _add_step(emr, cluster_id, "quick", "true")
    assert _step_end(ctx, emr, cluster_id, first) == "COMPLETED", "the first step should complete"
    after_first = _wait(lambda: emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"],
                        lambda s: s["State"] in TERMINAL | {"WAITING"},
                        cap_s=_budget_s(ctx, 120.0), what="the cluster settles after a step")
    assert after_first["State"] == "WAITING", (
        f"with keep-alive on the cluster should wait after its step, got {after_first!r}")

    second = _add_step(emr, cluster_id, "hold", "sleep 90")
    _wait(lambda: emr.describe_step(ClusterId=cluster_id, StepId=second)["Step"]["Status"]["State"],
          lambda s: s != "PENDING", cap_s=_budget_s(ctx, 300.0), what="the second step starts")
    emr.set_keep_job_flow_alive_when_no_steps(JobFlowIds=[cluster_id], KeepJobFlowAliveWhenNoSteps=False)
    flipped = _wait(lambda: emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["AutoTerminate"],
                    lambda v: v is True, cap_s=_budget_s(ctx, 60.0), what="AutoTerminate turns on")
    assert flipped is True, f"AutoTerminate should read True after the change, got {flipped!r}"

    assert _step_end(ctx, emr, cluster_id, second) == "COMPLETED", "the second step should complete"
    ended = _wait(lambda: emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"],
                  lambda s: s["State"] in TERMINAL, cap_s=_budget_s(ctx, 600.0),
                  what="the cluster ends after its last step")
    reason = ended.get("StateChangeReason", {}).get("Code")
    assert (ended["State"], reason) == ("TERMINATED", "ALL_STEPS_COMPLETED"), (
        f"the cluster should end TERMINATED with ALL_STEPS_COMPLETED, got {ended!r}")
    instance_state = _wait(
        lambda: ec2.describe_instances(InstanceIds=node)["Reservations"][0]["Instances"][0]["State"]["Name"],
        lambda s: s == "terminated", cap_s=_budget_s(ctx, 300.0), what="EC2 terminates the node")
    assert instance_state == "terminated", f"the node should be terminated, got {instance_state!r}"


_STEP_END = {"COMPLETED", "FAILED", "CANCELLED", "INTERRUPTED"}


def _add_step(emr, cluster_id: str, label: str, command: str) -> str:
    """Queue one shell step on the primary and return its id."""
    ids = emr.add_job_flow_steps(JobFlowId=cluster_id, Steps=[{
        "Name": label, "ActionOnFailure": "CONTINUE",
        "HadoopJarStep": {"Jar": "command-runner.jar", "Args": ["bash", "-c", command]},
    }])["StepIds"]
    assert len(ids) == 1 and ids[0].startswith("s-"), f"AddJobFlowSteps should return one s- id, got {ids!r}"
    return ids[0]


def _step_end(ctx, emr, cluster_id: str, step_id: str) -> str:
    """The end state a step reaches."""
    return _wait(lambda: emr.describe_step(ClusterId=cluster_id, StepId=step_id)["Step"]["Status"]["State"],
                 lambda s: s in _STEP_END, cap_s=_budget_s(ctx, 600.0), what=f"step {step_id} ends")


RELEASE = "emr-7.0.0"
NODE_TYPE = "m5.xlarge"
TERMINAL = {"TERMINATED", "TERMINATED_WITH_ERRORS"}
OWNER_TAG = [{"Key": "sim2real", "Value": "emr-xsvc"}]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": None}, "Action": "sts:AssumeRole"}],
}
# What EMR itself does in the account for an instance-group cluster in a private subnet.
_SERVICE_ACTIONS = [
    "ec2:AuthorizeSecurityGroupEgress", "ec2:AuthorizeSecurityGroupIngress",
    "ec2:CreateFleet", "ec2:CreateLaunchTemplate", "ec2:CreateLaunchTemplateVersion",
    "ec2:CreateNetworkInterface", "ec2:CreateSecurityGroup", "ec2:CreateTags",
    "ec2:DeleteLaunchTemplate", "ec2:DeleteNetworkInterface", "ec2:DeleteSecurityGroup",
    "ec2:DeleteTags", "ec2:Describe*", "ec2:DetachNetworkInterface",
    "ec2:ModifyInstanceAttribute", "ec2:RevokeSecurityGroupEgress",
    "ec2:RevokeSecurityGroupIngress", "ec2:RunInstances", "ec2:TerminateInstances",
    "ec2:DeleteVolume", "ec2:DetachVolume",
    "ec2:CreatePlacementGroup", "ec2:DeletePlacementGroup",
    "iam:GetRole", "iam:GetRolePolicy", "iam:ListInstanceProfiles", "iam:ListRolePolicies",
    "s3:Get*", "s3:List*",
    "cloudwatch:PutMetricAlarm", "cloudwatch:DescribeAlarms", "cloudwatch:DeleteAlarms",
]
# What the cluster's nodes call while they bootstrap and run steps.
_NODE_ACTIONS = [
    "cloudwatch:PutMetricData", "ec2:Describe*", "elasticmapreduce:Describe*",
    "elasticmapreduce:List*", "s3:Get*", "s3:List*", "s3:PutObject",
]


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, or what the runner has left less a margin when that is shorter."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _wait(probe, done, *, cap_s: float, what: str):
    """Read probe() with a backoff from 2 s until done(value); return it, or raise naming the last read."""
    end = time.monotonic() + cap_s
    pause = 2.0
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what}: not reached in {cap_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _gone_ok(fn, *codes: str) -> None:
    """Run a delete; only the resource's own not-found codes count as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _iam_delete(fn) -> None:
    """An IAM delete that waits out DeleteConflict while a terminated cluster releases a profile."""
    for attempt in range(8):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchEntity":
                return
            if code != "DeleteConflict" or attempt == 7:
                raise
        time.sleep(min(2.0 * 2 ** attempt, 20.0))


def _role(ctx, principal: str, actions: list, extra: list) -> str:
    """A role trusting principal with one inline policy; its teardown registered at once."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-emr-")[:64]
    trust = json.loads(json.dumps(_TRUST))
    trust["Statement"][0]["Principal"]["Service"] = principal
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=OWNER_TAG)
    ctx.on_cleanup(lambda: _iam_delete(lambda: iam.delete_role(RoleName=name)))
    doc = {"Version": "2012-10-17",
           "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}] + extra}
    iam.put_role_policy(RoleName=name, PolicyName="cluster", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(lambda: _iam_delete(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="cluster")))
    return name


def _roles(ctx) -> tuple:
    """(service role name, instance profile name) for one cluster, both the check's own."""
    iam = ctx.client("iam")
    node = _role(ctx, "ec2.amazonaws.com", _NODE_ACTIONS, [])
    iam.create_instance_profile(InstanceProfileName=node)
    ctx.on_cleanup(lambda: _iam_delete(
        lambda: iam.delete_instance_profile(InstanceProfileName=node)))
    iam.add_role_to_instance_profile(InstanceProfileName=node, RoleName=node)
    ctx.on_cleanup(lambda: _iam_delete(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=node, RoleName=node)))
    node_arn = iam.get_role(RoleName=node)["Role"]["Arn"]
    passrole = [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": node_arn}]
    service = _role(ctx, "elasticmapreduce.amazonaws.com", _SERVICE_ACTIONS, passrole)
    # fixed-wait: IAM exposes no condition for a new role becoming assumable; the launch retries too.
    time.sleep(10.0)
    return service, node


def _drop_vpc_groups(ec2, vpc_id: str) -> None:
    """Empty, then delete, the security groups EMR made in the VPC, waiting while ENIs drain."""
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
    end = time.monotonic() + 240.0
    while True:
        for g in groups():
            _gone_ok(lambda gid=g["GroupId"]: ec2.delete_security_group(GroupId=gid),
                     "InvalidGroup.NotFound", "DependencyViolation")
        left = [g["GroupId"] for g in groups()]
        if not left:
            return
        if time.monotonic() > end:
            raise RuntimeError(f"{len(left)} cluster security groups still in the VPC")
        time.sleep(2.0)


def _retry_dependency(fn, gone: str) -> None:
    """Delete a network resource, waiting out DependencyViolation with a bounded backoff."""
    for attempt in range(8):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(min(2.0 * 2 ** attempt, 15.0))


def _private_subnet(ctx) -> tuple:
    """(subnet id, vpc id): a VPC of the check's own with DNS on, no internet route and an S3
    gateway endpoint, in a zone that offers NODE_TYPE."""
    ec2 = ctx.client("ec2")
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [NODE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone in {ctx.region} offers {NODE_TYPE}: {sorted(offered)!r}"
    tagged = lambda kind: [{"ResourceType": kind, "Tags": OWNER_TAG}]  # noqa: E731
    vpc_id = ec2.create_vpc(CidrBlock="10.83.0.0/16",
                            TagSpecifications=tagged("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                             "InvalidVpcID.NotFound"))
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    s3_service = [s["ServiceName"] for s in ec2.describe_vpc_endpoint_services(
        Filters=[{"Name": "service-type", "Values": ["Gateway"]}])["ServiceDetails"]
        if s["ServiceName"].endswith(".s3")]
    assert len(s3_service) == 1, f"expected one S3 gateway endpoint service, got {s3_service!r}"
    main_table = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]["RouteTableId"]
    endpoint = ec2.create_vpc_endpoint(
        VpcId=vpc_id, ServiceName=s3_service[0], RouteTableIds=[main_table],
        TagSpecifications=tagged("vpc-endpoint"))["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: _drop_endpoint(ec2, endpoint))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.83.4.0/24",
                                  AvailabilityZone=zones[0],
                                  TagSpecifications=tagged("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                             "InvalidSubnetID.NotFound"))
    ctx.on_cleanup(lambda: _drop_vpc_groups(ec2, vpc_id))
    return subnet_id, vpc_id


def _drop_endpoint(ec2, endpoint_id: str) -> None:
    """DeleteVpcEndpoints answers a refusal inside Unsuccessful; anything but not-found raises."""
    failed = [u for u in ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id]).get("Unsuccessful", [])
              if u["Error"]["Code"] != "InvalidVpcEndpointId.NotFound"]
    if failed:
        raise RuntimeError(f"VPC endpoint delete refused: {failed!r}")


def _cluster_request(ctx, service, profile, subnet_id, groups) -> dict:
    """RunJobFlow arguments for a keep-alive Hadoop cluster of the given instance groups."""
    return {
        "Name": ctx.unique_name("sim2real-xsvc-emr-"),
        "ReleaseLabel": RELEASE,
        "Applications": [{"Name": "Hadoop"}],
        "Instances": {
            "InstanceGroups": [
                {"Name": role.lower(), "InstanceRole": role, "InstanceType": NODE_TYPE,
                 "InstanceCount": count} for role, count in groups],
            "Ec2SubnetId": subnet_id,
            "KeepJobFlowAliveWhenNoSteps": True,
            "TerminationProtected": False,
        },
        "JobFlowRole": profile,
        "ServiceRole": service,
        "VisibleToAllUsers": True,
        "Tags": OWNER_TAG,
    }


def _end_cluster(emr, cluster_id: str) -> None:
    """Lift protection (EMR turns it on for multi-primary clusters), terminate, wait until ended."""
    state = emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"]
    if state not in TERMINAL:
        emr.set_termination_protection(JobFlowIds=[cluster_id], TerminationProtected=False)
        emr.terminate_job_flows(JobFlowIds=[cluster_id])
    _wait(lambda: emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"],
          lambda s: s in TERMINAL, cap_s=600.0, what=f"cluster {cluster_id} terminates")


def _launch(ctx, request: dict) -> str:
    """RunJobFlow, retrying only a new instance profile not yet visible to EMR; registers the end."""
    emr = ctx.client("emr")
    for attempt in range(10):
        try:
            cluster_id = emr.run_job_flow(**request)["JobFlowId"]
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if "InstanceProfile" not in msg or attempt == 9:
                raise
        time.sleep(min(2.0 * 2 ** attempt, 20.0))
    ctx.on_cleanup(lambda: _end_cluster(emr, cluster_id))
    assert re.fullmatch(r"j-[0-9A-Z]{8,}", cluster_id), f"JobFlowId has an unexpected form: {cluster_id!r}"
    return cluster_id


def _until_waiting(ctx, cluster_id: str) -> dict:
    """Poll the cluster to WAITING or an end state; return the DescribeCluster body."""
    emr = ctx.client("emr")
    cluster = _wait(lambda: emr.describe_cluster(ClusterId=cluster_id)["Cluster"],
                    lambda c: c["Status"]["State"] in TERMINAL | {"WAITING"},
                    cap_s=_budget_s(ctx, 1200.0), what=f"cluster {cluster_id} is WAITING")
    assert cluster["Status"]["State"] == "WAITING", (
        f"the cluster should reach WAITING, got {cluster['Status']!r}")
    return cluster


def _running_ids(emr, cluster_id: str, role: str) -> list:
    """EC2 ids of the RUNNING instances EMR lists for one instance-group role."""
    found = []
    for page in emr.get_paginator("list_instances").paginate(
            ClusterId=cluster_id, InstanceGroupTypes=[role]):
        found += [i["Ec2InstanceId"] for i in page["Instances"]
                  if i["Status"]["State"] == "RUNNING"]
    return sorted(found)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

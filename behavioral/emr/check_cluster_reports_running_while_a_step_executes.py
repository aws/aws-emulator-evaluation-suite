"""cluster-reports-running-while-a-step-executes."""
from __future__ import annotations

import ipaddress
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-reports-running-while-a-step-executes"
GROUP = "cluster-state"
SERVICES = ["emr"]

RELEASE = "emr-7.10.0"
NODE_TYPE = "m5.xlarge"
# The check's own address space; the subnet is carved from it.
OWN_VPC_CIDR = "10.42.0.0/16"
LABEL = [{"Key": "sim2real", "Value": CHECK}]
DONE_STATES = {"TERMINATED", "TERMINATED_WITH_ERRORS"}
SETTLED = {"RUNNING", "WAITING", "TERMINATING"} | DONE_STATES
CLUSTER_ID = re.compile(r"^j-[0-9A-Z]{8,}$")
STEP_ID = re.compile(r"^s-[0-9A-Z]{8,}$")
ARN = re.compile(r"^arn:aws[a-z-]*:elasticmapreduce:[a-z0-9-]+:\d{12}:cluster/j-[0-9A-Z]+$")

_EMR_ACTIONS = [
    "ec2:AuthorizeSecurityGroupEgress", "ec2:AuthorizeSecurityGroupIngress",
    "ec2:CreateFleet", "ec2:CreateLaunchTemplate", "ec2:CreateNetworkInterface",
    "ec2:CreateSecurityGroup", "ec2:CreateTags", "ec2:DeleteLaunchTemplate",
    "ec2:DeleteNetworkInterface", "ec2:DeleteSecurityGroup", "ec2:DeleteTags",
    "ec2:DescribeAvailabilityZones", "ec2:DescribeAccountAttributes", "ec2:DescribeDhcpOptions",
    "ec2:DescribeImages", "ec2:DescribeInstanceStatus", "ec2:DescribeInstances",
    "ec2:DescribeKeyPairs", "ec2:DescribeLaunchTemplates", "ec2:DescribeNetworkAcls",
    "ec2:DescribeNetworkInterfaces", "ec2:DescribePrefixLists", "ec2:DescribeRouteTables",
    "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets", "ec2:DescribeTags",
    "ec2:DescribeVpcAttribute", "ec2:DescribeVpcEndpoints", "ec2:DescribeVpcEndpointServices",
    "ec2:DescribeVpcs", "ec2:DetachNetworkInterface", "ec2:ModifyImageAttribute",
    "ec2:ModifyInstanceAttribute", "ec2:RevokeSecurityGroupEgress", "ec2:RunInstances",
    "ec2:TerminateInstances", "ec2:DeleteVolume", "ec2:DescribeVolumeStatus",
    "ec2:DescribeVolumes", "ec2:DetachVolume", "iam:GetRole", "iam:GetRolePolicy",
    "iam:ListInstanceProfiles", "iam:ListRolePolicies", "s3:Get*", "s3:List*",
]
_NODE_ACTIONS = [
    "ec2:Describe*", "elasticmapreduce:Describe*", "elasticmapreduce:List*",
    "s3:GetObject", "s3:ListBucket", "cloudwatch:PutMetricData",
]


def _trust(service: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _undo(fn, *gone_codes: str):
    """A teardown that treats only the named not-found codes as already deleted."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _iam_delete(fn):
    """An IAM delete that waits out a DeleteConflict while EMR still releases the profile."""

    def run_it() -> None:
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
            time.sleep(min(20, 2 ** attempt))

    return run_it


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(0.0, min(cap_s, left - 60.0))


def _wait_for(read, done, what: str, limit_s: float, pause_s: float = 2.0):
    """Read until done(value) holds; raise naming the last value once limit_s passes."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{what} did not happen within {limit_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _state(emr, cluster_id: str) -> str:
    return emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"]


def _roles(ctx) -> tuple[str, str]:
    """A service role and an instance profile, each with only an inline policy."""
    iam = ctx.client("iam")
    service_role = ctx.unique_name("sim2real-behav-emrsvc-")
    node_role = ctx.unique_name("sim2real-behav-emrnode-")
    iam.create_role(RoleName=node_role, AssumeRolePolicyDocument=_trust("ec2.amazonaws.com"),
                    Tags=LABEL)
    ctx.on_cleanup(_iam_delete(lambda: iam.delete_role(RoleName=node_role)))
    iam.put_role_policy(RoleName=node_role, PolicyName="node", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _NODE_ACTIONS, "Resource": "*"}]}))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=node_role, PolicyName="node"),
                         "NoSuchEntity"))
    node_arn = iam.get_role(RoleName=node_role)["Role"]["Arn"]
    iam.create_instance_profile(InstanceProfileName=node_role, Tags=LABEL)
    ctx.on_cleanup(_iam_delete(lambda: iam.delete_instance_profile(InstanceProfileName=node_role)))
    iam.add_role_to_instance_profile(InstanceProfileName=node_role, RoleName=node_role)
    ctx.on_cleanup(_undo(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=node_role, RoleName=node_role), "NoSuchEntity"))

    iam.create_role(RoleName=service_role,
                    AssumeRolePolicyDocument=_trust("elasticmapreduce.amazonaws.com"), Tags=LABEL)
    ctx.on_cleanup(_iam_delete(lambda: iam.delete_role(RoleName=service_role)))
    iam.put_role_policy(RoleName=service_role, PolicyName="service", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": _EMR_ACTIONS, "Resource": "*"},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": node_arn},
        ]}))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=service_role,
                                                        PolicyName="service"), "NoSuchEntity"))
    # The launch below also retries while EMR cannot yet see the new profile.
    _wait_for(lambda: iam.get_instance_profile(InstanceProfileName=node_role)
              ["InstanceProfile"]["Roles"], bool, f"profile {node_role} holding its role", 60)
    return service_role, node_role


def _drop_network(ctx, ec2, vpc_id: str) -> None:
    """Delete the VPC once nothing EMR placed in it remains; retries in-use refusals briefly."""
    scope = [{"Name": "vpc-id", "Values": [vpc_id]}]
    stop = time.monotonic() + 600
    attempt = 0
    while True:
        try:
            ends = [e["VpcEndpointId"] for e in ec2.describe_vpc_endpoints(Filters=scope)["VpcEndpoints"]
                    if e["State"].lower() not in ("deleted", "deleting")]
            if ends:
                ec2.delete_vpc_endpoints(VpcEndpointIds=ends)
            groups = [g for g in ec2.describe_security_groups(Filters=scope)["SecurityGroups"]
                      if g["GroupName"] != "default"]
            for g in groups:
                if g["IpPermissions"]:
                    ec2.revoke_security_group_ingress(GroupId=g["GroupId"],
                                                      IpPermissions=g["IpPermissions"])
                if g["IpPermissionsEgress"]:
                    ec2.revoke_security_group_egress(GroupId=g["GroupId"],
                                                     IpPermissions=g["IpPermissionsEgress"])
            for g in groups:
                ec2.delete_security_group(GroupId=g["GroupId"])
            for s in ec2.describe_subnets(Filters=scope)["Subnets"]:
                ec2.delete_subnet(SubnetId=s["SubnetId"])
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code not in ("DependencyViolation", "InvalidGroup.NotFound") or time.monotonic() > stop:
                raise
        attempt += 1
        time.sleep(min(30, 2 ** attempt))


def _network(ctx) -> str:
    """A private subnet of the check's own VPC, reaching S3 through a gateway endpoint."""
    ec2 = ctx.client("ec2")
    zones = {z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]}
    offered = sorted(o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [NODE_TYPE]}])["InstanceTypeOfferings"]
        if o["Location"] in zones)
    assert offered, f"no available zone offers {NODE_TYPE}: zones {sorted(zones)!r}"
    spec = [{"ResourceType": "vpc", "Tags": LABEL}]
    vpc_id = ec2.create_vpc(CidrBlock=OWN_VPC_CIDR, TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_network(ctx, ec2, vpc_id))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    block = str(next(ipaddress.ip_network(OWN_VPC_CIDR).subnets(new_prefix=24)))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=block, AvailabilityZone=offered[0],
                                  TagSpecifications=[{"ResourceType": "subnet", "Tags": LABEL}]
                                  )["Subnet"]["SubnetId"]
    s3_service = [s["ServiceName"] for s in ec2.describe_vpc_endpoint_services(Filters=[
        {"Name": "service-type", "Values": ["Gateway"]}])["ServiceDetails"]
        if s["ServiceName"].endswith(".s3")]
    assert len(s3_service) == 1, f"expected one S3 gateway service, got {s3_service!r}"
    table = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]["RouteTableId"]
    ec2.create_vpc_endpoint(VpcId=vpc_id, VpcEndpointType="Gateway", ServiceName=s3_service[0],
                            RouteTableIds=[table],
                            TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": LABEL}])
    return subnet_id


def _terminate(ctx, emr, cluster_id: str) -> None:
    emr.terminate_job_flows(JobFlowIds=[cluster_id])
    _wait_for(lambda: _state(emr, cluster_id), lambda s: s in DONE_STATES,
              f"cluster {cluster_id} terminating", 900, pause_s=10)


def _launch(ctx, emr, subnet_id: str, service_role: str, node_role: str, steps: list) -> str:
    """RunJobFlow one on-demand primary node; retries only while IAM has not yet shown the profile."""
    request = dict(
        Name=ctx.unique_name("sim2real-behav-emr-"), ReleaseLabel=RELEASE,
        Applications=[{"Name": "Hadoop"}], ServiceRole=service_role, JobFlowRole=node_role,
        Instances={"Ec2SubnetId": subnet_id, "KeepJobFlowAliveWhenNoSteps": True,
                   "TerminationProtected": False,
                   "InstanceGroups": [{"Name": "primary", "InstanceRole": "MASTER",
                                       "InstanceType": NODE_TYPE, "InstanceCount": 1,
                                       "Market": "ON_DEMAND"}]},
        Steps=steps, Tags=LABEL, VisibleToAllUsers=True,
        AutoTerminationPolicy={"IdleTimeout": 900},
    )
    for attempt in range(8):
        try:
            cluster_id = emr.run_job_flow(**request)["JobFlowId"]
            break
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "").lower()
            if "instance profile" not in message and "instanceprofile" not in message or attempt == 7:
                raise
            time.sleep(2 ** attempt)
    ctx.on_cleanup(_undo(lambda: _terminate(ctx, emr, cluster_id)))
    assert CLUSTER_ID.match(cluster_id), f"RunJobFlow returned cluster id {cluster_id!r}"
    return cluster_id


def _in_listing(emr, states: list, cluster_id: str) -> bool:
    pages = emr.get_paginator("list_clusters").paginate(ClusterStates=states)
    return any(c["Id"] == cluster_id for page in pages for c in page["Clusters"])


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A cluster reports RUNNING, and lists under RUNNING, while its step executes, and returns
    to WAITING once that step is cancelled; DescribeStep then reports the step CANCELLED.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-overview.html
    """
    emr = ctx.client("emr")
    subnet_id = _network(ctx)
    service_role, node_role = _roles(ctx)
    hold = ctx.unique_name("sim2real-hold-")
    cluster_id = _launch(ctx, emr, subnet_id, service_role, node_role, steps=[{
        "Name": hold, "ActionOnFailure": "CONTINUE",
        "HadoopJarStep": {"Jar": "command-runner.jar", "Args": ["bash", "-c", "sleep 1500"]}}])

    cluster = emr.describe_cluster(ClusterId=cluster_id)["Cluster"]
    assert ARN.match(cluster["ClusterArn"]), f"ClusterArn {cluster['ClusterArn']!r}"
    settled = _wait_for(lambda: _state(emr, cluster_id), lambda s: s in SETTLED,
                        f"cluster {cluster_id} leaving provisioning", _budget(ctx, 1200), 15)
    assert settled == "RUNNING", f"with its step still executing the cluster reported {settled!r}"

    steps = emr.list_steps(ClusterId=cluster_id)["Steps"]
    assert [s["Name"] for s in steps] == [hold], f"ListSteps names {[s['Name'] for s in steps]!r}"
    step_id = steps[0]["Id"]
    assert STEP_ID.match(step_id), f"ListSteps step id {step_id!r}"
    running = _wait_for(lambda: emr.describe_step(ClusterId=cluster_id, StepId=step_id)
                        ["Step"]["Status"]["State"], lambda s: s != "PENDING",
                        f"step {step_id} starting", _budget(ctx, 300))
    assert running == "RUNNING", f"the held step reported {running!r}, expected RUNNING"
    assert _state(emr, cluster_id) == "RUNNING", "the cluster left RUNNING while its step ran"
    _wait_for(lambda: _in_listing(emr, ["RUNNING"], cluster_id), bool,
              f"ListClusters(RUNNING) naming {cluster_id}", _budget(ctx, 120))
    assert not _in_listing(emr, ["WAITING"], cluster_id), (
        "ListClusters(WAITING) named the cluster while its step was RUNNING")

    info = emr.cancel_steps(ClusterId=cluster_id, StepIds=[step_id],
                            StepCancellationOption="TERMINATE_PROCESS")["CancelStepsInfoList"]
    assert [(i["StepId"], i["Status"]) for i in info] == [(step_id, "SUBMITTED")], (
        f"CancelSteps answered {info!r}")
    final = _wait_for(lambda: emr.describe_step(ClusterId=cluster_id, StepId=step_id)
                      ["Step"]["Status"]["State"],
                      lambda s: s in ("CANCELLED", "COMPLETED", "FAILED", "INTERRUPTED"),
                      f"step {step_id} ending", _budget(ctx, 300))
    assert final == "CANCELLED", f"the cancelled step ended {final!r}"
    after = _wait_for(lambda: _state(emr, cluster_id), lambda s: s != "RUNNING",
                      f"cluster {cluster_id} leaving RUNNING", _budget(ctx, 300))
    assert after == "WAITING", f"with no step left the cluster reported {after!r}, expected WAITING"
    _wait_for(lambda: _in_listing(emr, ["WAITING"], cluster_id), bool,
              f"ListClusters(WAITING) naming {cluster_id}", _budget(ctx, 120))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

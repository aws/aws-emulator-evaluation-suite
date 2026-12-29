"""add-job-flow-steps-execution-role-without-runtime-roles-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-job-flow-steps-execution-role-without-runtime-roles-rejected"
GROUP = "steps"
SERVICES = ["emr"]

RELEASE_LABEL = "emr-7.12.0"
INSTANCE_TYPE = "m5.xlarge"
NETWORK = "10.73.0.0/16"
SUBNET = "10.73.8.0/24"
TAG = [{"Key": "sim2real", "Value": CHECK}]
ENDED = {"TERMINATED", "TERMINATED_WITH_ERRORS"}
STEP_ENDED = {"COMPLETED", "CANCELLED", "FAILED", "INTERRUPTED"}

SERVICE_ACTIONS = [
    "ec2:Describe*", "ec2:AuthorizeSecurityGroupEgress", "ec2:AuthorizeSecurityGroupIngress",
    "ec2:RevokeSecurityGroupEgress", "ec2:RevokeSecurityGroupIngress",
    "ec2:CreateSecurityGroup", "ec2:DeleteSecurityGroup", "ec2:CreateTags", "ec2:DeleteTags",
    "ec2:CreateNetworkInterface", "ec2:DeleteNetworkInterface", "ec2:DetachNetworkInterface",
    "ec2:CreateLaunchTemplate", "ec2:DeleteLaunchTemplate", "ec2:CreateFleet",
    "ec2:RunInstances", "ec2:TerminateInstances", "ec2:ModifyInstanceAttribute",
    "ec2:ModifyImageAttribute", "ec2:DeleteVolume", "ec2:DetachVolume",
    "iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies", "iam:ListInstanceProfiles",
    "s3:Get*", "s3:List*",
]
NODE_ACTIONS = [
    "ec2:Describe*", "elasticmapreduce:Describe*", "elasticmapreduce:List*",
    "s3:GetObject", "s3:ListBucket", "cloudwatch:PutMetricData",
]


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal call() raises; an answer instead is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, AWS answered {answer!r}")


def _left(ctx, want_s: float) -> float:
    """want_s, or less when the runner has less than that left (keeping a margin for teardown)."""
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return max(30.0, min(want_s, left - 420.0))


def _until(read, done, what: str, budget_s: float):
    """Read until done(value); back off from 2 s to 20 s; raise naming the last value at budget_s."""
    stop = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f} s")
        time.sleep(pause)
        pause = min(20.0, pause * 1.5)


def _delete(call, *gone: str):
    """A teardown running call(); only the resource's own not-found codes mean it is gone."""
    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return undo


def _delete_iam(call):
    """An IAM delete that waits out DeleteConflict while a terminated cluster lets go of it."""
    def undo() -> None:
        for attempt in range(8):
            try:
                call()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NoSuchEntity":
                    return
                if code != "DeleteConflict" or attempt == 7:
                    raise
            time.sleep(min(30, 2 * 2 ** attempt))
    return undo


def _trusting(service: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _role(ctx, iam, prefix: str, service: str, actions: list, extra: list = ()) -> tuple[str, str]:
    """(name, arn) of a tagged role trusting service with one inline policy; deletes registered."""
    name = ctx.unique_name(prefix)
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trusting(service),
                          Tags=TAG)["Role"]["Arn"]
    ctx.on_cleanup(_delete_iam(lambda n=name: iam.delete_role(RoleName=n)))
    statements = [{"Effect": "Allow", "Action": actions, "Resource": "*"}, *extra]
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_delete(lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="inline"),
                           "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of an unexpected form: {arn!r}")
    return name, arn


def _profile(ctx, iam, role: str) -> None:
    """An instance profile named as the role, holding it; removal and delete registered."""
    iam.create_instance_profile(InstanceProfileName=role, Tags=TAG)
    ctx.on_cleanup(_delete_iam(lambda: iam.delete_instance_profile(InstanceProfileName=role)))
    iam.add_role_to_instance_profile(InstanceProfileName=role, RoleName=role)
    ctx.on_cleanup(_delete(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=role, RoleName=role), "NoSuchEntity"))


def _remove_network(ec2, vpc_id: str) -> None:
    """Delete the gateway endpoint, the groups EMR made (rules first), the subnet, then the VPC."""
    where = [{"Name": "vpc-id", "Values": [vpc_id]}]
    stop = time.monotonic() + 600
    pause = 2.0
    while True:
        try:
            live = [e["VpcEndpointId"] for e in ec2.describe_vpc_endpoints(Filters=where)
                    ["VpcEndpoints"] if e["State"].lower() not in ("deleting", "deleted")]
            if live:
                ec2.delete_vpc_endpoints(VpcEndpointIds=live)
            groups = [g for g in ec2.describe_security_groups(Filters=where)["SecurityGroups"]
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
            for s in ec2.describe_subnets(Filters=where)["Subnets"]:
                ec2.delete_subnet(SubnetId=s["SubnetId"])
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code not in ("DependencyViolation", "InvalidGroup.NotFound") or time.monotonic() > stop:
                raise
        time.sleep(pause)
        pause = min(30.0, pause * 2)


def _private_subnet(ctx, ec2) -> str:
    """A subnet with no internet route in a zone offering INSTANCE_TYPE; S3 via a gateway endpoint."""
    up = {z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]}
    offering = sorted(o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}])["InstanceTypeOfferings"]
        if o["Location"] in up)
    assert offering, f"no available zone in {ctx.region} offers {INSTANCE_TYPE}: {sorted(up)!r}"
    vpc_id = ec2.create_vpc(CidrBlock=NETWORK, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": TAG}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _remove_network(ec2, vpc_id))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=SUBNET, AvailabilityZone=offering[0],
                                  TagSpecifications=[{"ResourceType": "subnet", "Tags": TAG}]
                                  )["Subnet"]["SubnetId"]
    gateway = f"com.amazonaws.{ctx.region}.s3"
    names = {s["ServiceName"] for s in ec2.describe_vpc_endpoint_services(Filters=[
        {"Name": "service-type", "Values": ["Gateway"]}])["ServiceDetails"]}
    assert gateway in names, f"the Region offers no S3 gateway endpoint service: {sorted(names)!r}"
    main_table = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "association.main", "Values": ["true"]}])["RouteTables"]
    assert len(main_table) == 1, f"the new VPC must have one main route table: {main_table!r}"
    ec2.create_vpc_endpoint(VpcId=vpc_id, VpcEndpointType="Gateway", ServiceName=gateway,
                            RouteTableIds=[main_table[0]["RouteTableId"]],
                            TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": TAG}])
    return subnet_id


def _cluster_state(emr, cluster_id: str) -> str:
    return emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"]


def _shut_down(ctx, emr, cluster_id: str) -> None:
    """TerminateJobFlows, then wait until EMR reports the cluster ended."""
    emr.terminate_job_flows(JobFlowIds=[cluster_id])
    _until(lambda: _cluster_state(emr, cluster_id), lambda s: s in ENDED,
           f"cluster {cluster_id} shutting down", 900)


def _launch(ctx, emr, subnet_id: str, service_role: str, node_role: str) -> str:
    """One on-demand primary node kept alive for steps; retried while EMR cannot see the profile."""
    request = {
        "Name": ctx.unique_name("sim2real-emr-runtime-"), "ReleaseLabel": RELEASE_LABEL,
        "Applications": [{"Name": "Hadoop"}], "ServiceRole": service_role,
        "JobFlowRole": node_role, "VisibleToAllUsers": True, "Tags": TAG,
        "AutoTerminationPolicy": {"IdleTimeout": 3600},
        "Instances": {
            "Ec2SubnetId": subnet_id, "KeepJobFlowAliveWhenNoSteps": True,
            "TerminationProtected": False,
            "InstanceGroups": [{"Name": "primary", "InstanceRole": "MASTER", "Market": "ON_DEMAND",
                                "InstanceType": INSTANCE_TYPE, "InstanceCount": 1}],
        },
    }
    for attempt in range(8):
        try:
            cluster_id = emr.run_job_flow(**request)["JobFlowId"]
            break
        except ClientError as exc:
            # A new profile or role is refused as invalid until IAM shows it to EMR.
            text = exc.response["Error"].get("Message", "").lower().replace(" ", "")
            if attempt == 7 or not ("instanceprofile" in text or "role" in text):
                raise
            time.sleep(min(30, 2 * 2 ** attempt))
    ctx.on_cleanup(_delete(lambda c=cluster_id: _shut_down(ctx, emr, c)))
    assert re.fullmatch(r"j-[0-9A-Z]{8,}", cluster_id), f"RunJobFlow returned {cluster_id!r}"
    return cluster_id


def _step(name: str) -> dict:
    return {"Name": name, "ActionOnFailure": "CONTINUE", "HadoopJarStep": {
        "Jar": "command-runner.jar", "Args": ["bash", "-c", "test 3 -gt 2"]}}


def _step_names(emr, cluster_id: str) -> list:
    pages = emr.get_paginator("list_steps").paginate(ClusterId=cluster_id)
    return sorted(s["Name"] for page in pages for s in page["Steps"])


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A step naming an ExecutionRoleArn is refused on a cluster launched without a runtime-role
    security configuration, and never queued, while the same step without the role runs to COMPLETED.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-steps-runtime-roles.html
    """
    ec2, iam, emr = ctx.client("ec2"), ctx.client("iam"), ctx.client("emr")

    subnet_id = _private_subnet(ctx, ec2)
    node_role, node_arn = _role(ctx, iam, "sim2real-emr-node-", "ec2.amazonaws.com", NODE_ACTIONS)
    _profile(ctx, iam, node_role)
    service_role, _ = _role(ctx, iam, "sim2real-emr-svc-", "elasticmapreduce.amazonaws.com",
                            SERVICE_ACTIONS,
                            [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": node_arn}])
    _, runtime_arn = _role(ctx, iam, "sim2real-emr-step-", "ec2.amazonaws.com", ["s3:ListBucket"])

    cluster_id = _launch(ctx, emr, subnet_id, service_role, node_role)
    state = _until(lambda: _cluster_state(emr, cluster_id),
                   lambda s: s == "WAITING" or s in ENDED | {"TERMINATING"},
                   f"cluster {cluster_id} reaching WAITING", _left(ctx, 1200))
    assert state == "WAITING", f"the cluster must wait for steps, it is {state!r}"
    cluster = emr.describe_cluster(ClusterId=cluster_id)["Cluster"]
    assert "SecurityConfiguration" not in cluster, (
        f"the cluster was launched without a security configuration: {cluster!r}")

    refused_name = ctx.unique_name("sim2real-with-role-")
    got = _refused(lambda: emr.add_job_flow_steps(
        JobFlowId=cluster_id, Steps=[_step(refused_name)], ExecutionRoleArn=runtime_arn))
    assert got == ("ValidationException", "Runtime roles are not supported on this cluster. "
                   "Please remove the ExecutionRoleArn parameter and re-run the request."), (
        f"a runtime role on a cluster without runtime roles must be refused, got {got!r}")
    queued = _step_names(emr, cluster_id)
    assert queued == [], f"the refused request must queue no step, ListSteps shows {queued!r}"

    control_name = ctx.unique_name("sim2real-no-role-")
    ids = emr.add_job_flow_steps(JobFlowId=cluster_id, Steps=[_step(control_name)])["StepIds"]
    assert len(ids) == 1 and re.fullmatch(r"s-[0-9A-Z]{8,}", ids[0]), (
        f"AddJobFlowSteps must return one step id, got {ids!r}")
    status = _until(lambda: emr.describe_step(ClusterId=cluster_id, StepId=ids[0])
                    ["Step"]["Status"], lambda s: s["State"] in STEP_ENDED,
                    f"step {ids[0]} finishing", _left(ctx, 600))
    assert status["State"] == "COMPLETED", f"the step without a role must complete: {status!r}"
    listed = _step_names(emr, cluster_id)
    assert listed == [control_name], f"only the accepted step must be listed, got {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

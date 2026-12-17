"""keep-alive-cleared-cluster-terminates-after-next-step."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "keep-alive-cleared-cluster-terminates-after-next-step"
GROUP = "step-execution"
SERVICES = ["ec2", "emr"]

NODE = "m5.xlarge"
RELEASE = "emr-7.14.0"
MARK = {"Key": "sim2real", "Value": CHECK}
ENDED = {"TERMINATED", "TERMINATED_WITH_ERRORS"}
SERVICE_EC2_ACTIONS = (
    "Describe*", "RunInstances", "TerminateInstances", "CreateFleet", "CreateTags", "DeleteTags",
    "CreateLaunchTemplate", "CreateLaunchTemplateVersion", "DeleteLaunchTemplate",
    "DeleteLaunchTemplateVersions", "CreateSecurityGroup", "DeleteSecurityGroup",
    "AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress", "RevokeSecurityGroupIngress",
    "RevokeSecurityGroupEgress", "CreateNetworkInterface", "DeleteNetworkInterface",
    "DetachNetworkInterface", "ModifyNetworkInterfaceAttribute", "ModifyInstanceAttribute",
    "DetachVolume", "DeleteVolume",
)


def _gone_ok(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, ok, what, budget_s):
    deadline, pause = time.monotonic() + budget_s, 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _within(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 300))


def _trust(principal):
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": principal}}]})


def _roles(ctx, iam):
    """A node role behind an instance profile, and a service role that may pass only it."""
    node = ctx.unique_name("sim2real-xsvc-emrnode-")[:64]
    svc = ctx.unique_name("sim2real-xsvc-emrsvc-")[:64]
    node_arn = iam.create_role(RoleName=node, AssumeRolePolicyDocument=_trust("ec2.amazonaws.com"),
                               Tags=[MARK])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=node), "NoSuchEntity"))
    iam.put_role_policy(RoleName=node, PolicyName="cluster-node", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "elasticmapreduce:DescribeCluster", "elasticmapreduce:ListBootstrapActions",
            "elasticmapreduce:ListInstanceGroups"]}]}))
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=node, PolicyName="cluster-node"),
                            "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=node, Tags=[MARK])
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_instance_profile(InstanceProfileName=node),
                            "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=node, RoleName=node)
    ctx.on_cleanup(_gone_ok(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=node, RoleName=node), "NoSuchEntity"))
    iam.create_role(RoleName=svc, AssumeRolePolicyDocument=_trust("elasticmapreduce.amazonaws.com"),
                    Tags=[MARK])
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=svc), "NoSuchEntity"))
    iam.put_role_policy(RoleName=svc, PolicyName="cluster-service", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": "*",
             "Action": [f"ec2:{a}" for a in SERVICE_EC2_ACTIONS] + [
                 "iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies",
                 "iam:GetInstanceProfile", "iam:ListInstanceProfiles"]},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": node_arn}]}))
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=svc, PolicyName="cluster-service"),
                            "NoSuchEntity"))
    return svc, node


def _drop_vpc(ec2, vpc_id):
    """Remove the endpoint, the groups the cluster used (rules first), subnets, then the VPC."""
    where = [{"Name": "vpc-id", "Values": [vpc_id]}]
    pause = 2.0
    for attempt in range(10):
        try:
            live = [e["VpcEndpointId"] for e in ec2.describe_vpc_endpoints(Filters=where)["VpcEndpoints"]
                    if e["State"].lower() not in ("deleting", "deleted")]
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
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 45.0)


def _network(ctx, ec2):
    """A VPC whose one subnet has no internet route; S3 is reached through a gateway endpoint."""
    offered = set()
    for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
            LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [NODE]}]):
        offered |= {o["Location"] for o in page["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {NODE}; offerings were {sorted(offered)!r}"
    spec = lambda kind: [{"ResourceType": kind, "Tags": [MARK]}]  # noqa: E731
    vpc_id = ec2.create_vpc(CidrBlock="10.74.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_vpc(ec2, vpc_id))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    subnet = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.74.8.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    tables = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["RouteTables"]
    ec2.create_vpc_endpoint(VpcId=vpc_id, VpcEndpointType="Gateway",
                            ServiceName=f"com.amazonaws.{ctx.region}.s3",
                            RouteTableIds=[t["RouteTableId"] for t in tables],
                            TagSpecifications=spec("vpc-endpoint"))
    return subnet


def _launch(ctx, emr, subnet, svc, node):
    """RunJobFlow for a one-node cluster kept alive with no steps; retried while new roles reach EMR."""
    pause = 2.0
    for attempt in range(10):
        try:
            return emr.run_job_flow(
                Name=ctx.unique_name("sim2real-xsvc-emr-keep-"), ReleaseLabel=RELEASE,
                ServiceRole=svc, JobFlowRole=node, VisibleToAllUsers=True, Tags=[MARK],
                Instances={"Ec2SubnetId": subnet, "KeepJobFlowAliveWhenNoSteps": True,
                           "TerminationProtected": False,
                           "InstanceGroups": [{"Name": "primary", "InstanceRole": "MASTER",
                                               "InstanceType": NODE, "InstanceCount": 1}]},
            )["JobFlowId"]
        except ClientError as exc:
            err = exc.response["Error"]
            text = err.get("Message", "").lower().replace(" ", "")
            settling = err["Code"] in ("ValidationException", "AccessDeniedException") and (
                "role" in text or "instanceprofile" in text)
            if not settling or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("RunJobFlow never accepted the new roles")


def _end_cluster(emr, cluster_id):
    """Terminate the cluster and wait for a terminal state, so its roles and VPC outlive it."""
    emr.terminate_job_flows(JobFlowIds=[cluster_id])
    _poll(lambda: emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"],
          lambda s: s in ENDED, "cluster termination", 900)


def _nodes(ec2, cluster_id):
    found = []
    for page in ec2.get_paginator("describe_instances").paginate(Filters=[
            {"Name": "tag:aws:elasticmapreduce:job-flow-id", "Values": [cluster_id]}]):
        for r in page["Reservations"]:
            found += [(i["InstanceId"], i["State"]["Name"], i.get("SubnetId")) for i in r["Instances"]]
    return found


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A kept-alive cluster returns to WAITING after a step; once keep-alive is cleared, its next
    step is its last: the cluster ends with ALL_STEPS_COMPLETED and its EC2 instance terminates.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-plan-longrunning-transient.html
    """
    ec2 = ctx.client("ec2")
    emr = ctx.client("emr")
    iam = ctx.client("iam")

    svc, node = _roles(ctx, iam)
    subnet = _network(ctx, ec2)
    cluster_id = _launch(ctx, emr, subnet, svc, node)
    ctx.on_cleanup(lambda: _end_cluster(emr, cluster_id))

    def status():
        st = emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]
        assert st["State"] not in ENDED | {"TERMINATING"}, f"cluster ended before WAITING: {st!r}"
        return st["State"]

    _poll(status, lambda s: s == "WAITING", "cluster state WAITING", _within(ctx, 1200))
    before = emr.describe_cluster(ClusterId=cluster_id)["Cluster"]
    assert before["AutoTerminate"] is False, f"AutoTerminate on a kept-alive cluster: {before['AutoTerminate']!r}"
    running = _poll(lambda: _nodes(ec2, cluster_id),
                    lambda n: n and all(state == "running" for _, state, _ in n),
                    "the cluster's instance running at EC2", 120)
    assert len(running) == 1, f"a one-node cluster has {len(running)} EC2 instances: {running!r}"
    assert running[0][2] == subnet, f"the node sits in subnet {running[0][2]!r}, not the cluster's"

    def add_step(label):
        return emr.add_job_flow_steps(JobFlowId=cluster_id, Steps=[{
            "Name": label, "ActionOnFailure": "CONTINUE",
            "HadoopJarStep": {"Jar": "command-runner.jar", "Args": ["bash", "-c", "exit 0"]}}],
        )["StepIds"][0]

    def step_state(step_id):
        return emr.describe_step(ClusterId=cluster_id, StepId=step_id)["Step"]["Status"]

    kept_step = add_step("kept-alive-step")
    kept = _poll(lambda: step_state(kept_step),
                 lambda s: s["State"] in ("COMPLETED", "FAILED", "CANCELLED", "INTERRUPTED"),
                 "the kept-alive step finishing", _within(ctx, 600))
    assert kept["State"] == "COMPLETED", f"the step run while kept alive ended as {kept!r}"
    _poll(status, lambda s: s == "WAITING", "cluster back in WAITING after its step",
          _within(ctx, 300))
    idle = emr.describe_cluster(ClusterId=cluster_id)["Cluster"]
    assert idle["Status"]["State"] == "WAITING", f"kept-alive cluster after its step: {idle['Status']!r}"
    assert idle["AutoTerminate"] is False, f"AutoTerminate after a kept-alive step: {idle['AutoTerminate']!r}"

    emr.set_keep_job_flow_alive_when_no_steps(JobFlowIds=[cluster_id],
                                              KeepJobFlowAliveWhenNoSteps=False)
    cleared = emr.describe_cluster(ClusterId=cluster_id)["Cluster"]
    assert cleared["AutoTerminate"] is True, (
        f"AutoTerminate after clearing keep-alive: {cleared['AutoTerminate']!r}")
    step_id = add_step("final-step")
    ended = _poll(lambda: emr.describe_cluster(ClusterId=cluster_id)["Cluster"],
                  lambda c: c["Status"]["State"] in ENDED, "the cluster ending after its step",
                  _within(ctx, 900))
    step = step_state(step_id)
    assert step["State"] == "COMPLETED", f"the final step ended as {step!r}"
    assert ended["Status"]["State"] == "TERMINATED", f"cluster ended as {ended['Status']!r}"
    reason = ended["Status"]["StateChangeReason"].get("Code")
    assert reason == "ALL_STEPS_COMPLETED", f"cluster ended for {ended['Status']['StateChangeReason']!r}"
    assert ended["AutoTerminate"] is True, f"AutoTerminate after clearing keep-alive: {ended['AutoTerminate']!r}"
    gone = _poll(lambda: _nodes(ec2, cluster_id),
                 lambda n: n and all(state == "terminated" for _, state, _ in n),
                 "the cluster's instance terminated at EC2", _within(ctx, 300))
    assert {i for i, _, _ in gone} == {running[0][0]}, f"instances after shutdown: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""modify-instance-fleet-over-length-id-refused-as-unknown."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-instance-fleet-over-length-id-refused-as-unknown"
GROUP = "validation"
SERVICES = ["emr"]

_RELEASE = "emr-7.12.0"
_TYPE = "m5.xlarge"
_LABEL = {"Key": "sim2real", "Value": "emr-fleet-bounds"}
_ENDED = ("TERMINATED", "TERMINATED_WITH_ERRORS")


def _wait_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 420.0))


def _gone_ok(fn, *codes: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _clear_vpc(ec2, vpc: str) -> None:
    where = [{"Name": "vpc-id", "Values": [vpc]}]
    eps = [e["VpcEndpointId"] for e in ec2.describe_vpc_endpoints(Filters=where)["VpcEndpoints"]
           if e["State"].lower() not in ("deleting", "deleted")]
    if eps:
        ec2.delete_vpc_endpoints(VpcEndpointIds=eps)
    delay = 2.0
    for attempt in range(10):
        try:
            sgs = [g for g in ec2.describe_security_groups(Filters=where)["SecurityGroups"]
                   if g["GroupName"] != "default"]
            for g in sgs:
                if g["IpPermissions"]:
                    ec2.revoke_security_group_ingress(GroupId=g["GroupId"],
                                                      IpPermissions=g["IpPermissions"])
                if g["IpPermissionsEgress"]:
                    ec2.revoke_security_group_egress(GroupId=g["GroupId"],
                                                     IpPermissions=g["IpPermissionsEgress"])
            for g in sgs:
                ec2.delete_security_group(GroupId=g["GroupId"])
            for sn in ec2.describe_subnets(Filters=where)["Subnets"]:
                ec2.delete_subnet(SubnetId=sn["SubnetId"])
            ec2.delete_vpc(VpcId=vpc)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _private_subnet(ctx, ec2) -> str:
    """A subnet in a new VPC reaching S3 through a gateway endpoint only."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings {sorted(offered)!r}"

    def tagged(kind):
        return [{"ResourceType": kind, "Tags": [_LABEL]}]

    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=tagged("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _clear_vpc(ec2, vpc))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.4.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=tagged("subnet"))["Subnet"]["SubnetId"]
    routes = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc]},
                                                {"Name": "association.main", "Values": ["true"]}])
    ec2.create_vpc_endpoint(VpcId=vpc, VpcEndpointType="Gateway",
                            ServiceName=f"com.amazonaws.{ctx.region}.s3",
                            RouteTableIds=[routes["RouteTables"][0]["RouteTableId"]],
                            TagSpecifications=tagged("vpc-endpoint"))
    return subnet


def _trust(service: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _cluster_roles(ctx, iam) -> tuple[str, str]:
    """An instance profile for the nodes and a service role, both with inline policies."""
    node = ctx.unique_name("sim2real-emrbound-node-")[:64]
    svc = ctx.unique_name("sim2real-emrbound-svc-")[:64]
    node_arn = iam.create_role(RoleName=node, AssumeRolePolicyDocument=_trust("ec2.amazonaws.com"),
                               Tags=[_LABEL])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: iam.delete_role(RoleName=node), "NoSuchEntity"))
    iam.put_role_policy(RoleName=node, PolicyName="emr-node", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "elasticmapreduce:DescribeCluster", "elasticmapreduce:ListInstanceGroups",
            "elasticmapreduce:ListInstanceFleets", "elasticmapreduce:ListBootstrapActions"]}]}))
    ctx.on_cleanup(lambda: _gone_ok(
        lambda: iam.delete_role_policy(RoleName=node, PolicyName="emr-node"), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=node, Tags=[_LABEL])
    ctx.on_cleanup(lambda: _gone_ok(
        lambda: iam.delete_instance_profile(InstanceProfileName=node), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=node, RoleName=node)
    ctx.on_cleanup(lambda: _gone_ok(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=node, RoleName=node), "NoSuchEntity"))

    iam.create_role(RoleName=svc, AssumeRolePolicyDocument=_trust("elasticmapreduce.amazonaws.com"),
                    Tags=[_LABEL])
    ctx.on_cleanup(lambda: _gone_ok(lambda: iam.delete_role(RoleName=svc), "NoSuchEntity"))
    ec2_verbs = ["Describe*", "CreateFleet", "RunInstances", "TerminateInstances", "CreateTags",
                 "DeleteTags", "CreateLaunchTemplate", "CreateLaunchTemplateVersion",
                 "DeleteLaunchTemplate", "DeleteLaunchTemplateVersions", "CreateSecurityGroup",
                 "DeleteSecurityGroup", "AuthorizeSecurityGroupIngress",
                 "AuthorizeSecurityGroupEgress", "RevokeSecurityGroupIngress",
                 "RevokeSecurityGroupEgress", "CreateNetworkInterface", "DeleteNetworkInterface",
                 "DetachNetworkInterface", "ModifyInstanceAttribute", "DetachVolume",
                 "DeleteVolume"]
    iam.put_role_policy(RoleName=svc, PolicyName="emr-service", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": "*",
             "Action": [f"ec2:{v}" for v in ec2_verbs] + [
                 "iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies",
                 "iam:GetInstanceProfile", "iam:ListInstanceProfiles"]},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": node_arn}]}))
    ctx.on_cleanup(lambda: _gone_ok(
        lambda: iam.delete_role_policy(RoleName=svc, PolicyName="emr-service"), "NoSuchEntity"))
    return svc, node


def _launch(ctx, emr, subnet: str, svc: str, node: str) -> str:
    """RunJobFlow with a primary and a core fleet; a role refusal is retried while IAM propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            return emr.run_job_flow(
                Name=ctx.unique_name("sim2real-emrbound-"), ReleaseLabel=_RELEASE,
                ServiceRole=svc, JobFlowRole=node, Tags=[_LABEL], VisibleToAllUsers=True,
                AutoTerminationPolicy={"IdleTimeout": 3600},
                Instances={"Ec2SubnetId": subnet, "KeepJobFlowAliveWhenNoSteps": True,
                           "TerminationProtected": False,
                           "InstanceFleets": [
                               {"InstanceFleetType": kind, "TargetOnDemandCapacity": 1,
                                "InstanceTypeConfigs": [{"InstanceType": _TYPE}]}
                               for kind in ("MASTER", "CORE")]},
            )["JobFlowId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] not in ("ValidationException", "AccessDeniedException") or attempt == 9
                    or not any(w in err.get("Message", "").lower() for w in ("role", "profile"))):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("RunJobFlow kept refusing the new roles")


def _terminate(emr, cluster: str, budget_s: float) -> None:
    """Terminate, then wait for a terminal state so the roles and network outlive the nodes."""
    emr.terminate_job_flows(JobFlowIds=[cluster])
    stop = time.monotonic() + budget_s
    while True:
        state = emr.describe_cluster(ClusterId=cluster)["Cluster"]["Status"]["State"]
        if state in _ENDED:
            return
        if time.monotonic() > stop:
            raise RuntimeError(f"cluster still {state} after {budget_s:.0f}s")
        time.sleep(2)




def _refusal(fn) -> tuple[str, str]:
    """The error code and message ``fn`` raises; a call that succeeds fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _until_ready(emr, cluster: str, budget_s: float) -> None:
    """Poll the cluster until it can take fleet changes; a terminal state fails at once."""
    stop = time.monotonic() + budget_s
    while True:
        status = emr.describe_cluster(ClusterId=cluster)["Cluster"]["Status"]
        if status["State"] in ("WAITING", "RUNNING"):
            return
        assert status["State"] not in _ENDED, (
            f"cluster ended before it was ready: {status['State']!r} {status.get('StateChangeReason')!r}")
        assert time.monotonic() < stop, f"cluster still {status['State']!r} after {budget_s:.0f}s"
        time.sleep(2)


def _fleets(emr, cluster: str) -> list:
    found, marker = [], None
    while True:
        page = emr.list_instance_fleets(ClusterId=cluster, **({"Marker": marker} if marker else {}))
        found.extend(page["InstanceFleets"])
        marker = page.get("Marker")
        if not marker:
            return found


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyInstanceFleet answers an InstanceFleetId of 256 and of 257 characters with the same
    refusal as a short unknown id and changes no fleet, while the cluster's own core fleet id is
    accepted.
    """
    emr = ctx.client("emr")
    unchecked = ctx.client("emr", config=Config(parameter_validation=False))
    subnet = _private_subnet(ctx, ctx.client("ec2"))
    svc, node = _cluster_roles(ctx, ctx.client("iam"))
    cluster = _launch(ctx, emr, subnet, svc, node)
    ctx.on_cleanup(lambda: _terminate(emr, cluster, 600.0))
    _until_ready(emr, cluster, _wait_s(ctx, 1200.0))

    core = [f["Id"] for f in _fleets(emr, cluster) if f["InstanceFleetType"] == "CORE"]
    assert len(core) == 1, f"the cluster lists core fleets {core!r}"
    own_id = core[0]
    emr.modify_instance_fleet(ClusterId=cluster, InstanceFleet={
        "InstanceFleetId": own_id, "TargetOnDemandCapacity": 1, "TargetSpotCapacity": 0})

    at_bound = "if-" + "Q" * 253
    for fleet_id in ("if-" + "Q" * 10, at_bound, at_bound + "Q"):
        code, message = _refusal(lambda fid=fleet_id: unchecked.modify_instance_fleet(
            ClusterId=cluster, InstanceFleet={"InstanceFleetId": fid, "TargetOnDemandCapacity": 1,
                                              "TargetSpotCapacity": 0}))
        assert code == "InvalidRequestException", f"a {len(fleet_id)}-character id gave {code!r}"
        assert message == f"Instance fleet id '{fleet_id}' is not valid.", (
            f"a {len(fleet_id)}-character id gave message {message!r}")

    after = sorted((f["InstanceFleetType"], f["Id"], f.get("TargetOnDemandCapacity"),
                    f.get("TargetSpotCapacity")) for f in _fleets(emr, cluster))
    assert [a[0] for a in after] == ["CORE", "MASTER"], f"fleets after the refusals: {after!r}"
    assert after[0][1:] == (own_id, 1, 0), f"the core fleet reads {after[0]!r} after the refusals"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

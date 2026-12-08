"""add-instance-fleet-of-core-type-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-instance-fleet-of-core-type-rejected"
GROUP = "negative-classes"
SERVICES = ["emr"]

_RELEASE = "emr-7.12.0"
_NODE_TYPE = "m5.xlarge"
_TAG = {"Key": "sim2real", "Value": "emr-core-fleet-refusal"}
_DONE = {"TERMINATED", "TERMINATED_WITH_ERRORS"}


def _budget(ctx, reserve_s: float, floor_s: float) -> float:
    """Seconds a wait may take: the run's remaining time less a reserve, never under the floor."""
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - reserve_s)


def _ignore(codes, fn) -> None:
    """Run ``fn``; only the resource's own not-found ``codes`` mean it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _drop_network(ec2, vpc_id: str) -> None:
    """Delete the endpoint, the EMR-made groups (after clearing their cross references), subnets, VPC."""
    scope = [{"Name": "vpc-id", "Values": [vpc_id]}]
    ends = [e["VpcEndpointId"] for e in ec2.describe_vpc_endpoints(Filters=scope)["VpcEndpoints"]
            if e["State"].lower() not in ("deleted", "deleting")]
    if ends:
        ec2.delete_vpc_endpoints(VpcEndpointIds=ends)
    pause = 2.0
    for attempt in range(10):
        try:
            for eni in ec2.describe_network_interfaces(Filters=scope)["NetworkInterfaces"]:
                if eni["Status"] == "available":
                    ec2.delete_network_interface(NetworkInterfaceId=eni["NetworkInterfaceId"])
            groups = [g for g in ec2.describe_security_groups(Filters=scope)["SecurityGroups"]
                      if g["GroupName"] != "default"]
            for g in groups:
                if g["IpPermissions"]:
                    ec2.revoke_security_group_ingress(GroupId=g["GroupId"], IpPermissions=g["IpPermissions"])
                if g["IpPermissionsEgress"]:
                    ec2.revoke_security_group_egress(
                        GroupId=g["GroupId"], IpPermissions=g["IpPermissionsEgress"])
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
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 40.0)


def _own_network(ctx, ec2) -> str:
    """A subnet with no internet route in a new VPC whose only way out is an S3 gateway endpoint."""
    zones = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]}
    offers = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_NODE_TYPE]}])["InstanceTypeOfferings"]}
    usable = sorted(zones & offers)
    assert usable, f"no available zone offers {_NODE_TYPE}: zones {sorted(zones)!r}"
    spec = lambda kind: [{"ResourceType": kind, "Tags": [_TAG]}]  # noqa: E731
    vpc_id = ec2.create_vpc(CidrBlock="10.41.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_network(ec2, vpc_id))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.41.8.0/24", AvailabilityZone=usable[0],
                                  TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    main_table = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]["RouteTableId"]
    ec2.create_vpc_endpoint(VpcId=vpc_id, VpcEndpointType="Gateway", RouteTableIds=[main_table],
                            ServiceName=f"com.amazonaws.{ctx.region}.s3",
                            TagSpecifications=spec("vpc-endpoint"))
    return subnet_id


def _roles(ctx, iam) -> tuple[str, str]:
    """The cluster's service role and node role, each with an inline policy of what EMR uses."""
    service = ctx.unique_name("sim2real-emrsvc-")[:64]
    node = ctx.unique_name("sim2real-emrnode-")[:64]

    def trust(principal: str) -> str:
        return json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]})

    node_arn = iam.create_role(RoleName=node, AssumeRolePolicyDocument=trust("ec2.amazonaws.com"),
                               Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _ignore({"NoSuchEntity"}, lambda: iam.delete_role(RoleName=node)))
    iam.put_role_policy(RoleName=node, PolicyName="node-reads", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "elasticmapreduce:Describe*", "elasticmapreduce:ListBootstrapActions",
            "elasticmapreduce:ListClusters", "elasticmapreduce:ListInstanceGroups"]}]}))
    ctx.on_cleanup(lambda: _ignore({"NoSuchEntity"}, lambda: iam.delete_role_policy(
        RoleName=node, PolicyName="node-reads")))
    iam.create_instance_profile(InstanceProfileName=node, Tags=[_TAG])
    ctx.on_cleanup(lambda: _ignore({"NoSuchEntity"}, lambda: iam.delete_instance_profile(
        InstanceProfileName=node)))
    iam.add_role_to_instance_profile(InstanceProfileName=node, RoleName=node)
    ctx.on_cleanup(lambda: _ignore({"NoSuchEntity"}, lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=node, RoleName=node)))

    iam.create_role(RoleName=service, AssumeRolePolicyDocument=trust("elasticmapreduce.amazonaws.com"),
                    Tags=[_TAG])
    ctx.on_cleanup(lambda: _ignore({"NoSuchEntity"}, lambda: iam.delete_role(RoleName=service)))
    ec2_actions = [f"ec2:{a}" for a in (
        "AuthorizeSecurityGroupEgress", "AuthorizeSecurityGroupIngress", "RevokeSecurityGroupEgress",
        "RevokeSecurityGroupIngress", "CreateSecurityGroup", "DeleteSecurityGroup", "CreateFleet",
        "CreateLaunchTemplate", "CreateLaunchTemplateVersion", "DeleteLaunchTemplate",
        "DeleteLaunchTemplateVersions", "CreateNetworkInterface", "DeleteNetworkInterface",
        "DetachNetworkInterface", "CreateTags", "DeleteTags", "RunInstances", "TerminateInstances",
        "ModifyInstanceAttribute", "DeleteVolume", "DetachVolume", "Describe*")]
    iam.put_role_policy(RoleName=service, PolicyName="cluster-provisioning", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": "*", "Action": ec2_actions + [
                "iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies", "iam:ListInstanceProfiles",
                "iam:GetInstanceProfile"]},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": node_arn}]}))
    ctx.on_cleanup(lambda: _ignore({"NoSuchEntity"}, lambda: iam.delete_role_policy(
        RoleName=service, PolicyName="cluster-provisioning")))
    return service, node


def _start_cluster(ctx, emr, subnet_id: str, service: str, node: str) -> str:
    """RunJobFlow with a primary and a core fleet; retries only while the new roles propagate."""
    fleet = lambda kind: {"InstanceFleetType": kind, "TargetOnDemandCapacity": 1,  # noqa: E731
                          "InstanceTypeConfigs": [{"InstanceType": _NODE_TYPE}]}
    pause = 2.0
    for attempt in range(10):
        try:
            return emr.run_job_flow(
                Name=ctx.unique_name("sim2real-corefleet-"), ReleaseLabel=_RELEASE,
                Instances={"Ec2SubnetId": subnet_id, "KeepJobFlowAliveWhenNoSteps": True,
                           "TerminationProtected": False,
                           "InstanceFleets": [fleet("MASTER"), fleet("CORE")]},
                AutoTerminationPolicy={"IdleTimeout": 3600},
                ServiceRole=service, JobFlowRole=node, VisibleToAllUsers=True, Tags=[_TAG],
            )["JobFlowId"]
        except ClientError as exc:
            text = exc.response["Error"].get("Message", "")
            if (exc.response["Error"]["Code"] != "ValidationException"
                    or not re.search(r"role|InstanceProfile", text, re.I) or attempt == 9):
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("RunJobFlow retries exhausted")


def _end_cluster(emr, cluster_id: str, budget_s: float) -> None:
    """Terminate and wait for a terminal state, so roles and network outlive the cluster."""
    emr.terminate_job_flows(JobFlowIds=[cluster_id])
    deadline = time.monotonic() + budget_s
    while True:
        state = emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"]
        if state in _DONE:
            return
        if time.monotonic() > deadline:
            raise RuntimeError(f"cluster still {state} after {budget_s:.0f}s of termination")
        time.sleep(2)


def _fleets(emr, cluster_id: str) -> list[dict]:
    out, marker = [], None
    while True:
        page = emr.list_instance_fleets(ClusterId=cluster_id, **({"Marker": marker} if marker else {}))
        out.extend(page["InstanceFleets"])
        marker = page.get("Marker")
        if not marker:
            return out


def _await(probe, budget_s: float, what: str):
    """Poll ``probe`` until it returns something truthy; raise naming ``what`` and its last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        done, last = probe()
        if done:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last seen {last!r}")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AddInstanceFleet adds only TASK fleets: a CORE fleet on a waiting cluster is refused with
    InvalidRequestException and no fleet appears, while the same fleet as TASK is accepted and listed.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-instance-fleet.html
    """
    emr, ec2, iam = ctx.client("emr"), ctx.client("ec2"), ctx.client("iam")

    subnet_id = _own_network(ctx, ec2)
    service, node = _roles(ctx, iam)
    cluster_id = _start_cluster(ctx, emr, subnet_id, service, node)
    ctx.on_cleanup(lambda: _end_cluster(emr, cluster_id, 600.0))
    assert re.fullmatch(r"j-[A-Z0-9]+", cluster_id), (
        f"cluster id has an unexpected form: {cluster_id!r}")

    def waiting():
        st = emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]
        if st["State"] in _DONE or st["State"] == "TERMINATING":
            raise AssertionError(f"cluster ended before it was ready: {st!r}")
        return st["State"] == "WAITING", st

    _await(waiting, _budget(ctx, 600.0, 900.0), "cluster state WAITING")
    original = {f["Id"]: f["InstanceFleetType"] for f in _fleets(emr, cluster_id)}
    assert sorted(original.values()) == ["CORE", "MASTER"], (
        f"fleet types before the add were {sorted(original.values())!r}")

    def config(kind: str) -> dict:
        return {"Name": "extra-nodes", "InstanceFleetType": kind, "TargetOnDemandCapacity": 1,
                "InstanceTypeConfigs": [{"InstanceType": _NODE_TYPE}]}

    got = _refusal(lambda: emr.add_instance_fleet(ClusterId=cluster_id, InstanceFleet=config("CORE")))
    want = ("InvalidRequestException", "Only task instance fleet may be added at job flow runtime.")
    assert got == want, f"adding a CORE fleet answered {got!r}"
    after = {f["Id"]: f["InstanceFleetType"] for f in _fleets(emr, cluster_id)}
    assert after == original, (
        f"the refused add changed the fleets: {sorted(after.values())!r} from {sorted(original.values())!r}")

    added = emr.add_instance_fleet(ClusterId=cluster_id, InstanceFleet=config("TASK"))
    assert added["ClusterId"] == cluster_id, "the accepted TASK add echoed a different cluster id"
    assert re.fullmatch(r"if-[A-Z0-9]+", added["InstanceFleetId"]), (
        f"fleet id has an unexpected form: {added['InstanceFleetId']!r}")
    final = {f["Id"]: f["InstanceFleetType"] for f in _fleets(emr, cluster_id)}
    assert final.get(added["InstanceFleetId"]) == "TASK" and len(final) == 3, (
        f"after the TASK add the fleets are {sorted(final.values())!r}; new one listed: "
        f"{added['InstanceFleetId'] in final}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

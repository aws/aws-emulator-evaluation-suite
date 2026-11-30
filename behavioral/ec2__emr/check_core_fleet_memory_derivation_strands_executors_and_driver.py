"""core-fleet-memory-derivation-strands-executors-and-driver."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "core-fleet-memory-derivation-strands-executors-and-driver"
GROUP = "sizing-derivation"
SERVICES = ['ec2', 'emr']


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Spark sizing derived from live reads (DescribeCluster spark-defaults, ListInstanceFleets, EC2
    DescribeInstanceTypes): the core m5.2xlarge has 32 GiB, which holds no 60G driver and one 23G
    executor, leaving 424 of 425 requested executors unplaceable."""
    emr, ec2 = ctx.client("emr"), ctx.client("ec2")
    cluster_id = _launch(ctx, _base(ctx))
    confs = emr.describe_cluster(ClusterId=cluster_id)["Cluster"].get("Configurations") or []
    sd = [c["Properties"] for c in confs if c.get("Classification") == "spark-defaults"]
    assert len(sd) == 1, f"expected one spark-defaults classification, got {confs!r}"
    sd = sd[0]
    core = [f for f in emr.list_instance_fleets(ClusterId=cluster_id)["InstanceFleets"]
            if f["InstanceFleetType"] == "CORE"]
    assert len(core) == 1, f"expected one CORE fleet, got {core!r}"
    core_target = core[0]["TargetOnDemandCapacity"]
    core_types = [s["InstanceType"] for s in core[0]["InstanceTypeSpecifications"]]
    assert core_types == [INSTANCE_TYPE], f"the core fleet should hold one {INSTANCE_TYPE} spec, got {core_types!r}"
    types = ec2.describe_instance_types(InstanceTypes=core_types)["InstanceTypes"]
    assert len(types) == 1, f"EC2 should resolve exactly the core type, got {[t.get('InstanceType') for t in types]!r}"
    mem_mib = types[0]["MemoryInfo"]["SizeInMiB"]
    vcpus = types[0]["VCpuInfo"]["DefaultVCpus"]
    assert (mem_mib, vcpus) == (32768, 8), f"{INSTANCE_TYPE} should be 32768 MiB / 8 vCPU, got {(mem_mib, vcpus)!r}"

    def gib(v: str) -> int:
        assert v[-1] in "Gg" and v[:-1].isdigit(), f"expected an integer-G memory value, got {v!r}"
        return int(v[:-1])

    node_gib = mem_mib // 1024
    per_executor = gib(sd["spark.executor.memory"]) + gib(sd["spark.yarn.executor.memoryOverhead"])
    requested = int(sd["spark.executor.instances"])
    placeable = (node_gib // per_executor) * core_target
    derived = {"driver_gib": gib(sd["spark.driver.memory"]), "node_gib": node_gib,
               "per_executor_gib": per_executor, "core_target": core_target,
               "placeable_executors": placeable, "unplaceable_executors": requested - placeable}
    want = {"driver_gib": 60, "node_gib": 32, "per_executor_gib": 23, "core_target": 1,
            "placeable_executors": 1, "unplaceable_executors": 424}
    assert derived == want, f"the sizing derivation should be {want!r}, got {derived!r}"
    assert derived["driver_gib"] > derived["node_gib"], f"the driver should exceed a node: {derived!r}"


# ===== helpers =====

INSTANCE_TYPE = "m5.2xlarge"
RELEASE_LABEL = "emr-5.36.1"
TERMINAL_STATES = {"TERMINATED", "TERMINATED_WITH_ERRORS"}
#: Teardown bound on a terminating cluster reaching a terminal state (minutes on AWS), sized so
#: it and the security-group delete after it fit the cleanup budget.
_TERMINATE_S = 540.0
#: A 1+1 m5.2xlarge instance-fleet cluster launches its instances within ~1 min and reaches WAITING
#: in ~4.5 min; three SparkPi steps finish within ~90 s. The tails are EC2 capacity.
_LAUNCH_DEADLINE_S = 600
_WAITING_DEADLINE_S = 1500
_STEPS_DEADLINE_S = 900

#: Deliberately misconfigured spark-defaults: sized for many large nodes while the core instance
#: fleet targets ONE m5.2xlarge.
SPARK_DEFAULTS = {
    "spark.dynamicAllocation.enabled": "false",
    "spark.sql.adaptive.enabled": "true",
    "spark.executor.memory": "20G",
    "spark.yarn.executor.memoryOverhead": "3G",
    "spark.yarn.maxAppAttempts": "1",
    "spark.shuffle.service.enabled": "false",
    "spark.executor.instances": "425",
    "spark.executor.cores": "4",
    "spark.driver.memory": "60G",
    "spark.driver.maxResultSize": "60G",
    "spark.sql.autoBroadcastJoinThreshold": "-1",
    "spark.driver.cores": "8",
    "spark.sql.shuffle.partitions": "3000",
    "spark.speculation": "false",
}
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

# Tags at creation propagate to the EC2 instances EMR launches.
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
    cluster terminated. Bounded; the last failure is printed."""
    for i in range(attempts):
        try:
            fn()
            return
        except Exception as exc:  # noqa: BLE001 - teardown
            if "NoSuchEntity" in str(exc):
                return
            if "DeleteConflict" not in str(exc) or i == attempts - 1:
                raise RuntimeError(f"IAM delete failed: {exc}") from exc
            time.sleep(delay_s)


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


def _subnet(ctx) -> str:
    """A private subnet of the check's own VPC, in an AZ that offers INSTANCE_TYPE: no internet
    gateway, and an S3 gateway endpoint on its route table, the route EMR needs to launch."""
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
    vpc = ec2.create_vpc(CidrBlock="10.67.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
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
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.67.1.0/24", AvailabilityZone=offered[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _net_delete(lambda: ec2.delete_subnet(SubnetId=subnet),
                                       "InvalidSubnetID.NotFound", deadline))
    return subnet


def _fleet(name: str, role: str, *types: str) -> dict:
    return {"Name": name, "InstanceFleetType": role, "TargetOnDemandCapacity": 1,
            "TargetSpotCapacity": 0,
            "InstanceTypeConfigs": [{"InstanceType": t} for t in (types or (INSTANCE_TYPE,))]}


def _params(ctx, service_role, profile, subnet_id) -> dict:
    """RunJobFlow arguments: emr-5.36.1, Spark/Zeppelin/Hadoop/Pig, one m5.2xlarge on-demand unit in
    each of a primary-node and a core-node instance fleet, the misconfigured spark-defaults,
    TERMINATE_AT_TASK_COMPLETION, one concurrent step."""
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
        "Configurations": [
            {"Classification": "spark", "Properties": {"maximizeResourceAllocation": "false"}},
            {"Classification": "spark-defaults", "Properties": dict(SPARK_DEFAULTS)},
        ],
        "ScaleDownBehavior": "TERMINATE_AT_TASK_COMPLETION",
        "StepConcurrencyLevel": 1,
        "JobFlowRole": profile,
        "ServiceRole": service_role,
        "VisibleToAllUsers": True,
        "Tags": MANAGED_TAGS,
        # Cost net: an abandoned keep-alive cluster self-terminates once idle.
        "AutoTerminationPolicy": {"IdleTimeout": 900},
    }


def _base(ctx) -> dict:
    """Roles, profile, subnet and a managed security-group pair minted for this check, as RunJobFlow
    params. Even a cluster left STARTING ~30 s makes EMR create its default ElasticMapReduce-* groups."""
    params = _params(ctx, _service_role(ctx), _instance_profile(ctx), _subnet(ctx))
    _managed_security_groups(ctx, params)
    return params


def _state(ctx, cluster_id: str) -> str:
    return ctx.client("emr").describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"]


def _terminate(ctx, cluster_id: str) -> str:
    """Clear protection, terminate, poll to a terminal state; return the state reached."""
    emr = ctx.client("emr")
    for fn in (lambda: emr.set_termination_protection(JobFlowIds=[cluster_id],
                                                      TerminationProtected=False),
               lambda: emr.terminate_job_flows(JobFlowIds=[cluster_id])):
        try:
            fn()
        except Exception:  # noqa: BLE001 - re-raised unless the cluster is already ending
            state = _state(ctx, cluster_id)
            if state != "TERMINATING" and state not in TERMINAL_STATES:
                raise
    try:
        return _poll(lambda: _state(ctx, cluster_id), lambda s: s in TERMINAL_STATES,
                     timeout_s=_TERMINATE_S, interval_s=2.0,
                     description=f"cluster {cluster_id} reaches a terminal state")
    except Exception as exc:  # noqa: BLE001 - teardown
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if (
            not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(f"cluster {cluster_id} did not terminate: {exc}") from exc
        return "UNKNOWN"


def _launch(ctx, params) -> str:
    """RunJobFlow, retrying only the instance-profile propagation refusal and throttling, with the
    terminate registered before the id is used anywhere."""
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
            time.sleep(2)
    ctx.on_cleanup(lambda: _terminate(ctx, cluster_id))
    return cluster_id


def _rejected_code(ctx, params) -> str:
    """The code RunJobFlow raises for params. A cluster that is wrongly ACCEPTED is torn down."""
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
            return exc.response["Error"]["Code"]
        ctx.on_cleanup(lambda: _terminate(ctx, cluster_id))
        raise AssertionError(
            f"RunJobFlow accepted the request (cluster {cluster_id}); real AWS rejects it"
        )


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _fleets_by_type(ctx, cluster_id: str) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for f in ctx.client("emr").list_instance_fleets(ClusterId=cluster_id)["InstanceFleets"]:
        out.setdefault(f["InstanceFleetType"], []).append(f)
    return out


def _subnet_vpc(ctx, subnet_id: str) -> str:
    return ctx.client("ec2").describe_subnets(SubnetIds=[subnet_id])["Subnets"][0]["VpcId"]


def _drop_security_groups(ctx, group_ids: list[str]) -> list[str]:
    """Revoke every ingress rule and group-referencing egress rule (EMR adds mutual references,
    which block deletion), then delete the groups, retrying DependencyViolation while ENIs drain.
    A rule or group already gone is skipped; anything else raises. Returns the ids still present."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    live = ec2.describe_security_groups(
        Filters=[{"Name": "group-id", "Values": list(group_ids)}])["SecurityGroups"]
    for g in live:
        refs = [r for r in g.get("IpPermissionsEgress") or [] if r.get("UserIdGroupPairs")]
        for revoke, perms in ((ec2.revoke_security_group_ingress, g.get("IpPermissions")),
                              (ec2.revoke_security_group_egress, refs)):
            if not perms:
                continue
            try:
                revoke(GroupId=g["GroupId"], IpPermissions=perms)
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("InvalidPermission.NotFound",
                                                         "InvalidGroup.NotFound"):
                    raise
    pending = [g["GroupId"] for g in live]
    deadline = time.monotonic() + 300.0
    while pending and time.monotonic() < deadline:
        for gid in list(pending):
            try:
                ec2.delete_security_group(GroupId=gid)
                pending.remove(gid)
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "InvalidGroup.NotFound":
                    pending.remove(gid)
                elif code != "DependencyViolation":
                    raise
        if pending:
            time.sleep(2.0)
    if pending:
        raise RuntimeError(f"security groups {pending} still present")
    return pending


def _managed_security_groups(ctx, params) -> tuple[str, str]:
    """Primary, core and service-access security groups of our own, so EMR does not create its
    default ElasticMapReduce-* groups. The delete is registered before launch, so it runs after termination."""
    ec2 = ctx.client("ec2")
    vpc_id = _subnet_vpc(ctx, params["Instances"]["Ec2SubnetIds"][0])
    ids = []
    for role in ("primary", "core", "service"):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-scn-emr-{role}-"),
            Description=f"EMR managed security group for {role} nodes", VpcId=vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": MANAGED_TAGS}])["GroupId"]
        ids.append(gid)
    ctx.on_cleanup(lambda: _drop_security_groups(ctx, ids))
    # A cluster in a private subnet reaches the EMR service over this port; EMR adds every other
    # cross-group rule itself once the cluster launches.
    ec2.authorize_security_group_ingress(GroupId=ids[2], IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 9443, "ToPort": 9443,
        "UserIdGroupPairs": [{"GroupId": ids[0]}]}])
    params["Instances"]["EmrManagedMasterSecurityGroup"] = ids[0]
    params["Instances"]["EmrManagedSlaveSecurityGroup"] = ids[1]
    params["Instances"]["ServiceAccessSecurityGroup"] = ids[2]
    return ids[0], ids[1]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

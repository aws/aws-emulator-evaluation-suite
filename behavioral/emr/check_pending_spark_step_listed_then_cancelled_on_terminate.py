"""pending-spark-step-listed-then-cancelled-on-terminate."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "pending-spark-step-listed-then-cancelled-on-terminate"
GROUP = "steps"
SERVICES = ['emr']


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A new cluster lists no steps; a step added while it starts is listed PENDING, echoing its
    HadoopJarStep args, and terminating the cluster before it is ready cancels the step.
    """
    emr = ctx.client("emr")
    cluster_id = _launch(ctx, _base(ctx))
    first = emr.list_steps(ClusterId=cluster_id)["Steps"]
    assert first == [], f"no step was submitted, ListSteps should be empty, got {first!r}"
    args = ["spark-submit", "--deploy-mode", "cluster", "--class", "org.apache.spark.examples.SparkPi",
            "/usr/lib/spark/examples/jars/spark-examples.jar", "10"]
    step_ids = emr.add_job_flow_steps(JobFlowId=cluster_id, Steps=[{
        "Name": "spark-pi", "ActionOnFailure": "CONTINUE",
        "HadoopJarStep": {"Jar": "command-runner.jar", "Args": args}}])["StepIds"]
    assert len(step_ids) == 1, f"one step was added, got ids {step_ids!r}"
    listed = emr.list_steps(ClusterId=cluster_id)["Steps"]
    got = [(s["Id"], s["Name"], s["Config"].get("Jar"), s["Config"].get("Args"), s["ActionOnFailure"])
           for s in listed]
    assert got == [(step_ids[0], "spark-pi", "command-runner.jar", args, "CONTINUE")], (
        f"ListSteps should report exactly the added step, got {got!r}"
    )
    # A cluster still starting after the listing was starting during it, so no step could run;
    # once it is ready, the step may already have been picked up.
    cluster_after_list = _state(ctx, cluster_id)
    allowed = {"PENDING"} if cluster_after_list in _NOT_READY_STATES else {"PENDING", "RUNNING"}
    assert listed[0]["Status"]["State"] in allowed, (
        f"a step on a {cluster_after_list} cluster should be {sorted(allowed)}, got {listed[0]['Status']!r}"
    )
    end = _terminate(ctx, cluster_id, timeout_s=_budget_s(ctx, 1200.0))
    assert end == "TERMINATED", f"the cluster should terminate cleanly, got {end!r}"
    final_step = _poll(lambda: emr.describe_step(ClusterId=cluster_id, StepId=step_ids[0])["Step"],
                       lambda st: st["Status"]["State"] not in ("PENDING", "RUNNING"),
                       timeout_s=_budget_s(ctx, 120.0), interval_s=2.0, ctx=ctx,
                       description="the pending step leaves PENDING after termination")
    final = final_step["Status"]["State"]
    cluster_ready = "ReadyDateTime" in emr.describe_cluster(
        ClusterId=cluster_id)["Cluster"]["Status"].get("Timeline", {})
    # A cluster terminated before it became ready never ran a step.
    if not cluster_ready:
        assert final == "CANCELLED", f"a step that never ran should end CANCELLED, got {final_step['Status']!r}"
    else:
        assert final in ("CANCELLED", "COMPLETED", "FAILED"), (
            f"a step on a cluster that became ready should end in a terminal state, got {final_step['Status']!r}"
        )


# ===== helpers =====

INSTANCE_TYPE = "m5.2xlarge"
RELEASE_LABEL = "emr-5.36.1"
TERMINAL_STATES = {"TERMINATED", "TERMINATED_WITH_ERRORS"}
_NOT_READY_STATES = ("STARTING", "BOOTSTRAPPING")
#: A 1+1 m5.2xlarge fleet cluster launches in ~1 min and reaches WAITING in ~4.5 min; the
#: headroom covers EC2 capacity delays.
_LAUNCH_DEADLINE_S = 600
_WAITING_DEADLINE_S = 1500
_STEPS_DEADLINE_S = 900

#: Deliberately oversized spark-defaults: sized for many large nodes while the core instance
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

# Tags at creation propagate to the EC2 instances EMR launches, so a leftover can be found by tag.
MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-scn"},
]


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition", ctx=None):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = _teardown_deadline(ctx, timeout_s)
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    if ctx is not None and _budget_spent(ctx):
        raise TimeoutError(f"{description}: the run budget ended first; not graded")
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _retry_iam_delete(fn, attempts=40, delay_s=2.0, ctx=None) -> None:
    """An IAM delete, retrying DeleteConflict: IAM can still see a profile in use just after the
    cluster terminated. Bounded; the last failure is printed rather than swallowed silently."""
    for i in range(attempts):
        try:
            fn()
            return
        except Exception as exc:  # noqa: BLE001 - teardown
            if "NoSuchEntity" in str(exc):
                return
            if "DeleteConflict" not in str(exc) or i == attempts - 1 or _cleanup_spent(ctx):
                raise RuntimeError(f"IAM delete failed: {exc}") from exc
            time.sleep(delay_s)


def _service_role(ctx) -> str:
    """An EMR service role under a unique name, teardown registered right after each create."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-emr-svc-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_EMR_TRUST)
    ctx.on_cleanup(lambda: _retry_iam_delete(lambda: iam.delete_role(RoleName=name), ctx=ctx))
    iam.attach_role_policy(RoleName=name, PolicyArn=SERVICE_POLICY)
    ctx.on_cleanup(lambda: _retry_iam_delete(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=SERVICE_POLICY), ctx=ctx))
    return name


def _instance_profile(ctx) -> str:
    """The EC2 role plus an instance profile of the same name (RunJobFlow's JobFlowRole is a
    PROFILE name). LIFO teardown yields the only order IAM accepts."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-emr-ec2-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_EC2_TRUST)
    ctx.on_cleanup(lambda: _retry_iam_delete(lambda: iam.delete_role(RoleName=name), ctx=ctx))
    iam.attach_role_policy(RoleName=name, PolicyArn=EC2_POLICY)
    ctx.on_cleanup(lambda: _retry_iam_delete(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=EC2_POLICY), ctx=ctx))
    iam.create_instance_profile(InstanceProfileName=name)
    ctx.on_cleanup(lambda: _retry_iam_delete(
        lambda: iam.delete_instance_profile(InstanceProfileName=name), ctx=ctx))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(lambda: _retry_iam_delete(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name), ctx=ctx))
    return name


def _subnet(ctx) -> str:
    """This check's private subnet (see _private_network)."""
    return _private_network(ctx, INSTANCE_TYPE)[1]


def _fleet(name: str, role: str, *types: str) -> dict:
    return {"Name": name, "InstanceFleetType": role, "TargetOnDemandCapacity": 1,
            "TargetSpotCapacity": 0,
            "InstanceTypeConfigs": [{"InstanceType": t} for t in (types or (INSTANCE_TYPE,))]}


def _params(ctx, service_role, profile, subnet_id) -> dict:
    """RunJobFlow arguments: emr-5.36.1, Spark/Zeppelin/Hadoop/Pig, one m5.2xlarge on-demand unit in
    each of a primary and a CORE instance fleet, the oversized spark-defaults, one concurrent step."""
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
    """Roles, profile, subnet and a managed security-group pair minted for this check, returned as
    RunJobFlow params. Own groups matter even for a cluster terminated while STARTING: otherwise EMR
    creates the account-default EMR-managed default security groups in the VPC."""
    params = _params(ctx, _service_role(ctx), _instance_profile(ctx), _subnet(ctx))
    _managed_security_groups(ctx, params)
    return params


def _state(ctx, cluster_id: str) -> str:
    return ctx.client("emr").describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"]


def _terminate(ctx, cluster_id: str, *, timeout_s: float = 540.0) -> str:
    """Clear protection, terminate, poll to a terminal state. Returns the state reached; raises
    when the cluster does not terminate within timeout_s."""
    from botocore.exceptions import ClientError

    emr = ctx.client("emr")
    for fn in (lambda: emr.set_termination_protection(JobFlowIds=[cluster_id],
                                                      TerminationProtected=False),
               lambda: emr.terminate_job_flows(JobFlowIds=[cluster_id])):
        try:
            fn()
        except ClientError:
            # Only a cluster that has already terminated may refuse these calls.
            if _state(ctx, cluster_id) not in TERMINAL_STATES:
                raise
    return _poll(lambda: _state(ctx, cluster_id), lambda s: s in TERMINAL_STATES,
                 timeout_s=timeout_s, interval_s=2.0, ctx=ctx,
                 description=f"cluster {cluster_id} reaches a terminal state")


def _launch(ctx, params) -> str:
    """RunJobFlow, retrying only the instance-profile propagation refusal and throttling, and
    register the terminate BEFORE the id is used anywhere."""
    from botocore.exceptions import ClientError

    emr = ctx.client("emr")
    deadline = time.monotonic() + 180.0
    while True:
        try:
            cluster_id = _run_job_flow_propagated(ctx, emr, **params)["JobFlowId"]
            break
        except ClientError as exc:
            msg = str(exc).lower()
            transient = "invalid instanceprofile" in msg or "throttl" in msg or "rate exceeded" in msg
            if not transient or time.monotonic() > deadline:
                raise
            time.sleep(2.0)
    ctx.on_cleanup(lambda: _terminate(ctx, cluster_id))
    return cluster_id


def _rejected_code(ctx, params) -> str:
    """The code RunJobFlow raises for params. A cluster that is wrongly ACCEPTED is torn down."""
    from botocore.exceptions import ClientError

    emr = ctx.client("emr")
    deadline = time.monotonic() + 180.0
    while True:
        try:
            cluster_id = _run_job_flow_propagated(ctx, emr, **params)["JobFlowId"]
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
    """The AWS error code fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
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
    """Revoke every ingress and group-referencing egress rule (EMR adds mutual references, which
    block deletion), then delete them, retrying DependencyViolation while terminated instances'
    ENIs drain. Returns the ids still present; raises when a group outlives the deadline."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    try:
        live = ec2.describe_security_groups(
            Filters=[{"Name": "group-id", "Values": list(group_ids)}])["SecurityGroups"]
        for g in live:
            if g.get("IpPermissions"):
                ec2.revoke_security_group_ingress(GroupId=g["GroupId"], IpPermissions=g["IpPermissions"])
            refs = [r for r in g.get("IpPermissionsEgress") or [] if r.get("UserIdGroupPairs")]
            if refs:
                ec2.revoke_security_group_egress(GroupId=g["GroupId"], IpPermissions=refs)
        pending = [g["GroupId"] for g in live]
        deadline = _teardown_deadline(ctx, 120.0)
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
    except Exception as exc:  # noqa: BLE001 - teardown
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("InvalidGroup.NotFound", "InvalidPermission.NotFound"):
            raise RuntimeError(f"security groups {group_ids}: {exc}") from exc
        return list(group_ids)


def _managed_security_groups(ctx, params) -> tuple[str, str]:
    """Primary, core and service-access security groups of our own, so EMR does not mint its
    account-default ElasticMapReduce-* groups. The delete is registered BEFORE the cluster
    launches, so LIFO runs it after the cluster has terminated."""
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


def _run_job_flow_propagated(ctx, emr, **params):
    """RunJobFlow, retrying every 2 s while IAM has not yet propagated a new instance profile to EMR
    ("Failed to authorize instance profile"), to min(180 s, the check's time left); raises the rest."""
    from botocore.exceptions import ClientError

    left = None if ctx is None else ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else min(180.0, left))
    while True:
        try:
            return emr.run_job_flow(**params)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = (err["Code"] == "AccessDeniedException"
                           and "failed to authorize instance profile" in err.get("Message", "").lower())
            if not propagating or time.monotonic() >= deadline:
                raise
        time.sleep(2)


# ===== private network =====
#: The check's own VPC: its clusters sit in a subnet with no internet route, and a gateway
#: endpoint to S3 (all EMR needs there) is the only way out.
_PRIVATE_VPC_CIDR = "10.0.0.0/16"
_PRIVATE_SUBNET_CIDR = "10.0.0.0/24"
#: The suite's cleanup budget: one deadline per run, started by the first teardown that asks for
#: it; every teardown wait of the run is cut to it.
_CLEANUP_BUDGET_S = 900.0
_cleanup_deadlines: dict[int, tuple[object, float]] = {}
_CLUSTERS: dict[int, tuple[object, set[str]]] = {}
_NETWORK_RETRY = frozenset({
    "DependencyViolation", "InvalidGroup.NotFound", "InvalidPermission.NotFound",
    "InvalidSubnetID.NotFound", "InvalidNetworkInterfaceID.NotFound",
})
_NETWORKS: dict[int, tuple[object, tuple[str, str]]] = {}


def _private_network(ctx, instance_type: str = "m5.xlarge") -> tuple[str, str]:
    """(vpc_id, subnet_id) of this check's private network, created on first use in a zone that
    offers instance_type; its teardown is registered before any cluster is placed in it."""
    hit = _NETWORKS.get(id(ctx))
    if hit is not None and hit[0] is ctx:
        return hit[1]
    ec2 = ctx.client("ec2")
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]},
                 {"Name": "location", "Values": zones}])["InstanceTypeOfferings"]}
    usable = [z for z in zones if z in offered]
    assert usable, f"no available zone offers {instance_type}: zones {zones!r}"
    tags = [{"Key": "sim2real:managed", "Value": "true"}]
    vpc_id = ec2.create_vpc(CidrBlock=_PRIVATE_VPC_CIDR, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tags}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_private_network(ctx, vpc_id))
    ctx.client("emr").meta.events.register(
        "after-call.emr.RunJobFlow", lambda parsed, **_: _track_cluster(ctx, parsed.get("JobFlowId")))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_PRIVATE_SUBNET_CIDR, AvailabilityZone=usable[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tags}])["Subnet"]["SubnetId"]
    table = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]["RouteTableId"]
    ec2.create_vpc_endpoint(
        VpcId=vpc_id, VpcEndpointType="Gateway", RouteTableIds=[table],
        ServiceName=f"com.amazonaws.{ec2.meta.region_name}.s3",
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": tags}])
    _NETWORKS[id(ctx)] = (ctx, (vpc_id, subnet_id))
    return vpc_id, subnet_id


def _cleanup_deadline(ctx) -> float:
    """The run's one teardown deadline, started by the first teardown that asks for it."""
    hit = _cleanup_deadlines.get(id(ctx))
    if hit is None or hit[0] is not ctx:
        hit = _cleanup_deadlines[id(ctx)] = (ctx, time.monotonic() + _CLEANUP_BUDGET_S)
    return hit[1]


def _teardown_deadline(ctx, cap_s: float) -> float:
    """A teardown wait's deadline: cap_s from now, cut to the run's cleanup deadline given its ctx."""
    own = time.monotonic() + cap_s
    return own if ctx is None else min(own, _cleanup_deadline(ctx))


def _cleanup_spent(ctx) -> bool:
    """The run's cleanup deadline has passed; never without a ctx."""
    return ctx is not None and time.monotonic() >= _cleanup_deadline(ctx)


def _track_cluster(ctx, cluster_id) -> None:
    """Record a cluster this check created, so the network teardown waits for it to terminate."""
    if cluster_id:
        hit = _CLUSTERS.get(id(ctx))
        if hit is None or hit[0] is not ctx:
            hit = _CLUSTERS[id(ctx)] = (ctx, set())
        hit[1].add(cluster_id)


def _drop_private_network(ctx, vpc_id: str) -> None:
    """Delete the check's VPC: wait for its EMR clusters to terminate, delete its endpoints, wait for
    its interfaces to release, clear then delete every non-default group (EMR's reference each other),
    route tables, subnets, the VPC. Retries in-use refusals every 2 s to the run's cleanup deadline."""
    from botocore.exceptions import ClientError

    _NETWORKS.pop(id(ctx), None)
    tracked = _CLUSTERS.pop(id(ctx), (ctx, set()))
    created = tracked[1] if tracked[0] is ctx else set()
    ec2 = ctx.client("ec2")
    emr = ctx.client("emr")
    in_vpc = [{"Name": "vpc-id", "Values": [vpc_id]}]
    deadline = _cleanup_deadline(ctx)

    def _emr_state(cluster_id: str) -> str:
        try:
            return emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"]
        except ClientError as exc:
            err = exc.response["Error"]
            message = err.get("Message", "").lower()
            if err["Code"] == "ClusterNotFound" or (
                    err["Code"] == "InvalidRequestException"
                    and ("not found" in message or "is not valid" in message)):
                return "TERMINATED"
            raise

    def _teardown_pass() -> str:
        """One pass: what the VPC still waits on, or "" once it is deleted."""
        clusters = sorted(created | {t["Value"] for r in ec2.describe_instances(Filters=in_vpc)["Reservations"]
                                     for i in r["Instances"] for t in i.get("Tags", [])
                                     if t["Key"] == "aws:elasticmapreduce:job-flow-id"})
        for cluster_id in clusters:
            state = _emr_state(cluster_id)
            if state not in ("TERMINATED", "TERMINATED_WITH_ERRORS"):
                return f"cluster {cluster_id} is {state}"
        endpoints = [e for e in ec2.describe_vpc_endpoints(Filters=in_vpc)["VpcEndpoints"]
                     if e["State"].lower() != "deleted"]
        live = [e["VpcEndpointId"] for e in endpoints if e["State"].lower() != "deleting"]
        if live:
            failed = [u for u in ec2.delete_vpc_endpoints(VpcEndpointIds=live).get("Unsuccessful", [])
                      if u["Error"]["Code"] != "InvalidVpcEndpointId.NotFound"]
            if failed:
                raise RuntimeError(f"VPC endpoints of {vpc_id} not deleted: {failed!r}")
        if endpoints:
            return f"endpoints {[e['VpcEndpointId'] for e in endpoints]!r} are deleting"
        interfaces = ec2.describe_network_interfaces(Filters=in_vpc)["NetworkInterfaces"]
        attached = [n["NetworkInterfaceId"] for n in interfaces if n["Status"] != "available"]
        if attached:
            return f"interfaces {attached!r} are still attached"
        for n in interfaces:
            ec2.delete_network_interface(NetworkInterfaceId=n["NetworkInterfaceId"])
        groups = [g for g in ec2.describe_security_groups(Filters=in_vpc)["SecurityGroups"]
                  if g["GroupName"] != "default"]
        for g in groups:
            if g.get("IpPermissions"):
                ec2.revoke_security_group_ingress(GroupId=g["GroupId"], IpPermissions=g["IpPermissions"])
            if g.get("IpPermissionsEgress"):
                ec2.revoke_security_group_egress(
                    GroupId=g["GroupId"], IpPermissions=g["IpPermissionsEgress"])
        for g in groups:
            ec2.delete_security_group(GroupId=g["GroupId"])
        for table in ec2.describe_route_tables(Filters=in_vpc)["RouteTables"]:
            associations = table.get("Associations", [])
            if any(a.get("Main") for a in associations):
                continue
            for a in associations:
                ec2.disassociate_route_table(AssociationId=a["RouteTableAssociationId"])
            ec2.delete_route_table(RouteTableId=table["RouteTableId"])
        for s in ec2.describe_subnets(Filters=in_vpc)["Subnets"]:
            ec2.delete_subnet(SubnetId=s["SubnetId"])
        ec2.delete_vpc(VpcId=vpc_id)
        return ""

    while True:
        try:
            waiting = _teardown_pass()
            if not waiting:
                return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code not in _NETWORK_RETRY:
                raise RuntimeError(f"VPC {vpc_id} teardown: {exc}") from exc
            waiting = str(exc)
        if time.monotonic() >= deadline:
            raise RuntimeError(f"VPC {vpc_id} teardown missed the cleanup deadline: {waiting}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

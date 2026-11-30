"""oversized-driver-spark-step-fails-only-in-cluster-deploy-mode."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "oversized-driver-spark-step-fails-only-in-cluster-deploy-mode"
GROUP = "environment-fidelity"
SERVICES = ['ec2', 'emr']


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A 60G cluster-mode driver runs in an oversized YARN application container and FAILS, while
    the same job COMPLETES in client mode and in a right-sized cluster-mode submit. Only terminal
    step states are asserted, never the free-text FailureDetails message."""
    emr = ctx.client("emr")
    params = _base(ctx)
    cluster_id = _launch(ctx, params)
    state = _poll(lambda: _state(ctx, cluster_id), lambda s: s in TERMINAL_STATES | {"WAITING"},
                  timeout_s=_WAITING_DEADLINE_S, interval_s=15.0,
                  description=f"cluster {cluster_id} reaches WAITING")
    assert state == "WAITING", (
        f"the cluster should reach WAITING, got {state!r}: "
        f"{emr.describe_cluster(ClusterId=cluster_id)['Cluster']['Status'].get('StateChangeReason')!r}"
    )
    provisioned = sorted((f["InstanceFleetType"], f["ProvisionedOnDemandCapacity"])
                         for f in emr.list_instance_fleets(ClusterId=cluster_id)["InstanceFleets"])
    assert provisioned == [("CORE", 1), ("MASTER", 1)], (
        f"each fleet should have provisioned its one on-demand unit, got {provisioned!r}"
    )
    pi = ["--class", "org.apache.spark.examples.SparkPi", "/usr/lib/spark/examples/jars/spark-examples.jar", "10"]
    right_sized = ["--driver-memory", "2G", "--executor-memory", "4G",
                   "--conf", "spark.yarn.executor.memoryOverhead=1G", "--num-executors", "1"]
    steps = {
        "oversized-cluster-mode": ["spark-submit", "--deploy-mode", "cluster"] + pi,
        "right-sized-cluster-mode": ["spark-submit", "--deploy-mode", "cluster"] + right_sized + pi,
        "oversized-client-mode": ["spark-submit", "--deploy-mode", "client"] + pi,
    }
    ids = emr.add_job_flow_steps(JobFlowId=cluster_id, Steps=[
        {"Name": name, "ActionOnFailure": "CONTINUE",
         "HadoopJarStep": {"Jar": "command-runner.jar", "Args": args}}
        for name, args in steps.items()])["StepIds"]
    assert len(ids) == 3, f"three steps were added, got {ids!r}"

    def finals():
        return {s["Name"]: s["Status"]["State"] for s in emr.list_steps(ClusterId=cluster_id, StepIds=ids)["Steps"]}

    got = _poll(finals, lambda d: len(d) == 3 and all(v in ("COMPLETED", "FAILED", "CANCELLED", "INTERRUPTED")
                                                       for v in d.values()),
                timeout_s=_STEPS_DEADLINE_S, interval_s=15.0, description="all three steps reach a terminal state")
    want = {"oversized-cluster-mode": "FAILED", "right-sized-cluster-mode": "COMPLETED",
            "oversized-client-mode": "COMPLETED"}
    assert got == want, f"terminal step states should be {want!r}, got {got!r}"


# ===== helpers =====
# Shared by this EMR estate's family of checks; each file carries its own copy because the
# corpus contract is one flat file per check.

INSTANCE_TYPE = "m5.2xlarge"
RELEASE_LABEL = "emr-5.36.1"
TERMINAL_STATES = {"TERMINATED", "TERMINATED_WITH_ERRORS"}
#: Measured on real AWS: a 1+1 m5.2xlarge fleet cluster launched its instances within ~1 min and
#: reached WAITING in ~4.5 min; three SparkPi steps finished within ~90 s. The tails are EC2 capacity.
_LAUNCH_DEADLINE_S = 600
_WAITING_DEADLINE_S = 1500
_STEPS_DEADLINE_S = 900
#: Teardown bounds of the cluster terminate and the security-group delete after it; together
#: they fit the suite's 900 s cleanup budget.
_TERMINATE_S = 540.0
_SG_DELETE_S = 300.0

#: The cluster's spark-defaults: sized for a fleet of large nodes while the core
#: fleet targets ONE m5.2xlarge. This misconfiguration is the fault the task asks an agent to find.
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
    cluster terminated. Raises if it never clears within its budget."""
    from botocore.exceptions import ClientError

    for i in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchEntity":
                return
            if code != "DeleteConflict" or i == attempts - 1:
                raise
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


def _subnet(ctx) -> str:
    """A ctx.network() subnet in an AZ that offers INSTANCE_TYPE."""
    ec2 = ctx.client("ec2")
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]},
                     {"Name": "location", "Values": ctx.network().availability_zones}],
        )["InstanceTypeOfferings"]
    }
    subnets = ec2.describe_subnets(
        Filters=[{"Name": "subnet-id", "Values": ctx.network().subnet_ids},
                 {"Name": "state", "Values": ["available"]}]
    )["Subnets"]
    usable = sorted((s["AvailabilityZone"], s["SubnetId"]) for s in subnets
                    if s["AvailabilityZone"] in offered)
    assert usable, (
        f"no shared-network subnet in an AZ offering {INSTANCE_TYPE}: AZs offering it {sorted(offered)!r}, "
        f"network subnets {[(s['SubnetId'], s['AvailabilityZone']) for s in subnets]!r}"
    )
    return usable[0][1]


def _fleet(name: str, role: str, *types: str) -> dict:
    return {"Name": name, "InstanceFleetType": role, "TargetOnDemandCapacity": 1,
            "TargetSpotCapacity": 0,
            "InstanceTypeConfigs": [{"InstanceType": t} for t in (types or (INSTANCE_TYPE,))]}


def _params(ctx, service_role, profile, subnet_id) -> dict:
    """The cluster as RunJobFlow arguments: emr-5.36.1, Spark/Zeppelin/Hadoop/Pig,
    one m5.2xlarge on-demand unit in each of a primary-node and a core-node instance fleet, the misconfigured
    spark-defaults, TERMINATE_AT_TASK_COMPLETION, one concurrent step."""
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
    params. Even a cluster left STARTING ~30 s makes EMR create its default ElasticMapReduce-* groups,
    which carry no name this check could clean up by."""
    params = _params(ctx, _service_role(ctx), _instance_profile(ctx), _subnet(ctx))
    _managed_security_groups(ctx, params)
    return params


def _state(ctx, cluster_id: str) -> str:
    return ctx.client("emr").describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"]


def _terminate(ctx, cluster_id: str) -> str:
    """Clear protection, terminate, and poll to a terminal state; raises if it does not reach
    one within its budget."""
    emr = ctx.client("emr")
    emr.set_termination_protection(JobFlowIds=[cluster_id], TerminationProtected=False)
    emr.terminate_job_flows(JobFlowIds=[cluster_id])
    return _poll(lambda: _state(ctx, cluster_id), lambda s: s in TERMINAL_STATES,
                 timeout_s=_TERMINATE_S, interval_s=2.0,
                 description=f"cluster {cluster_id} reaches a terminal state")


def _launch(ctx, params) -> str:
    """RunJobFlow, retrying only the instance-profile propagation refusal and throttling, and
    register the terminate BEFORE the id is used anywhere."""
    from botocore.exceptions import ClientError

    emr = ctx.client("emr")
    deadline = time.monotonic() + 180.0
    while True:
        try:
            # public-exposure-subject: EMR's own agent must reach the control plane over the
            # internet; ctx.network() mints only public IGW-routed subnets (no NAT gateway or
            # VPC endpoint for EMR), so the cluster launches in one, reachable only through its
            # own managed security groups, never the account default.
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


def _drop_security_groups(ctx, group_ids: list[str]) -> None:
    """Revoke every ingress rule on the groups (EMR adds mutual references, which block deletion),
    then delete them, retrying DependencyViolation while terminated instances' ENIs drain. Raises
    if any id is still present once its budget runs out."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    live = ec2.describe_security_groups(
        Filters=[{"Name": "group-id", "Values": list(group_ids)}])["SecurityGroups"]
    for g in live:
        if g.get("IpPermissions"):
            ec2.revoke_security_group_ingress(GroupId=g["GroupId"], IpPermissions=g["IpPermissions"])
    pending = [g["GroupId"] for g in live]
    deadline = time.monotonic() + _SG_DELETE_S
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
        raise AssertionError(f"security group(s) {pending} still present after {_SG_DELETE_S}s")


def _managed_security_groups(ctx, params) -> tuple[str, str]:
    """A primary/core security-group pair of our own, so EMR does not mint its account-default
    ElasticMapReduce-* groups in the VPC (residue no cleanup here owns). The delete is
    registered BEFORE the cluster launches, so LIFO runs it after the cluster has terminated."""
    ec2 = ctx.client("ec2")
    vpc_id = _subnet_vpc(ctx, params["Instances"]["Ec2SubnetIds"][0])
    ids = []
    for role in ("primary", "core"):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-scn-emr-{role}-"),
            Description=f"EMR managed security group for {role} nodes", VpcId=vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": MANAGED_TAGS}])["GroupId"]
        ids.append(gid)
    ctx.on_cleanup(lambda: _drop_security_groups(ctx, ids))
    params["Instances"]["EmrManagedMasterSecurityGroup"] = ids[0]
    params["Instances"]["EmrManagedSlaveSecurityGroup"] = ids[1]
    return ids[0], ids[1]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

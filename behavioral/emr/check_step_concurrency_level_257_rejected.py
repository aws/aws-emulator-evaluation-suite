"""step-concurrency-level-257-rejected."""

from __future__ import annotations

import copy
import json
import time

from behavioral_harness import tags

CHECK = "step-concurrency-level-257-rejected"
GROUP = "step-validation"
SERVICES = ['emr']


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunJobFlow rejects StepConcurrencyLevel 257 with the exact message AWS gives: 256 is the
    maximum under the default StepExecutionMode STANDARD, and creates no cluster. The boundary
    value 256 is accepted and reads back as 256.
    """
    emr = ctx.client("emr")
    base = _base(ctx)
    control_id = _launch(ctx, base)
    assert _state(ctx, control_id) not in TERMINAL_STATES, (
        f"positive control: the unmodified request should be accepted and starting, got {_state(ctx, control_id)!r}"
    )
    bad = copy.deepcopy(base)
    bad["Name"] = ctx.unique_name("sim2real-scn-emr-neg-")
    bad["StepConcurrencyLevel"] = 257
    code, message = _rejection(ctx, bad)
    expected = (
        "StepConcurrencyLevel 257 exceeds the maximum (256) for StepExecutionMode STANDARD. "
        "Set StepExecutionMode to DISTRIBUTED for up to 6400 concurrent steps."
    )
    assert (code, message) == ("ValidationException", expected), (
        f"expected ValidationException {expected!r}, got {code!r} {message!r}"
    )
    named = [c["Id"] for c in emr.list_clusters(
        ClusterStates=["STARTING", "BOOTSTRAPPING", "RUNNING", "WAITING"])["Clusters"]
        if c["Name"] == bad["Name"]]
    assert named == [], f"the refused request must create no cluster, found {named!r}"

    edge = copy.deepcopy(base)
    edge["Name"] = ctx.unique_name("sim2real-scn-emr-edge-")
    edge["StepConcurrencyLevel"] = 256
    edge_id = _launch(ctx, edge)
    got = emr.describe_cluster(ClusterId=edge_id)["Cluster"].get("StepConcurrencyLevel")
    assert got == 256, f"the boundary value 256 should be accepted and read back, got {got!r}"


# ===== helpers =====

INSTANCE_TYPE = "m5.2xlarge"
RELEASE_LABEL = "emr-5.36.1"
TERMINAL_STATES = {"TERMINATED", "TERMINATED_WITH_ERRORS"}

#: A spark-defaults classification sized for a fleet of large nodes while the core fleet targets
#: ONE m5.2xlarge; carried as Configurations on the RunJobFlow call under test.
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

# Tags at creation propagate to the EC2 instances EMR launches, so leftovers can be found by tag.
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
    cluster terminated. Bounded; the last failure raises rather than being swallowed."""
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


def _subnet(ctx) -> str:
    """A private subnet of a VPC this check creates, in an AZ that offers INSTANCE_TYPE.

    No internet gateway is attached, so nothing the cluster launches is reachable from outside.
    """
    ec2 = ctx.client("ec2")
    offered = sorted(
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    )
    assert offered, f"no availability zone in {ctx.region} offers {INSTANCE_TYPE}"
    vpc_id = ec2.create_vpc(
        CidrBlock="10.62.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": MANAGED_TAGS}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_vpc(ctx, vpc_id))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.62.1.0/24", AvailabilityZone=offered[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": MANAGED_TAGS}],
    )["Subnet"]["SubnetId"]
    return subnet_id


def _fleet(name: str, role: str, *types: str) -> dict:
    return {"Name": name, "InstanceFleetType": role, "TargetOnDemandCapacity": 1,
            "TargetSpotCapacity": 0,
            "InstanceTypeConfigs": [{"InstanceType": t} for t in (types or (INSTANCE_TYPE,))]}


def _params(ctx, service_role, profile, subnet_id) -> dict:
    """RunJobFlow arguments for a primary+CORE instance-fleet cluster on emr-5.36.1: one
    m5.2xlarge on-demand unit in each fleet, Spark/Zeppelin/Hadoop/Pig applications, keep-alive,
    one concurrent step."""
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
    """Roles, a private subnet and RunJobFlow params minted fresh for this check."""
    subnet_id = _subnet(ctx)
    return _params(ctx, _service_role(ctx), _instance_profile(ctx), subnet_id)


def _state(ctx, cluster_id: str) -> str:
    return ctx.client("emr").describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"]


def _terminate(ctx, cluster_id: str) -> str:
    """Teardown: clear protection, terminate, and poll to a terminal state; any failure raises."""
    emr = ctx.client("emr")
    if _state(ctx, cluster_id) in TERMINAL_STATES:
        return _state(ctx, cluster_id)
    emr.set_termination_protection(JobFlowIds=[cluster_id], TerminationProtected=False)
    emr.terminate_job_flows(JobFlowIds=[cluster_id])
    return _poll(lambda: _state(ctx, cluster_id), lambda s: s in TERMINAL_STATES,
                 timeout_s=600.0, interval_s=2.0,
                 description=f"cluster {cluster_id} reaches a terminal state")


def _launch(ctx, params) -> str:
    """RunJobFlow, retrying only the instance-profile propagation refusal and throttling, and
    register the terminate BEFORE the id is used anywhere."""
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
            time.sleep(2.0)
    ctx.on_cleanup(lambda: _terminate(ctx, cluster_id))
    return cluster_id


def _rejection(ctx, params) -> tuple[str, str]:
    """The (code, message) RunJobFlow raises for params. A cluster that is wrongly ACCEPTED is torn down."""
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
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        ctx.on_cleanup(lambda: _terminate(ctx, cluster_id))
        raise AssertionError(
            f"RunJobFlow accepted the request (cluster {cluster_id}); real AWS rejects it"
        )


def _drop_vpc(ctx, vpc_id: str) -> None:
    """Delete the check's VPC: every non-default group in it (EMR's own included, rules first, as
    they reference each other), its subnet, then the VPC. Retries DependencyViolation every 2 s
    while terminated instances' interfaces drain; raises at the deadline."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    in_vpc = [{"Name": "vpc-id", "Values": [vpc_id]}]
    retry = ("DependencyViolation", "InvalidGroup.NotFound", "InvalidPermission.NotFound",
             "InvalidSubnetID.NotFound")
    deadline = time.monotonic() + 300.0
    while True:
        try:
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
            for s in ec2.describe_subnets(Filters=in_vpc)["Subnets"]:
                ec2.delete_subnet(SubnetId=s["SubnetId"])
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code not in retry or time.monotonic() >= deadline:
                raise RuntimeError(f"VPC {vpc_id} teardown: {exc}") from exc
            time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

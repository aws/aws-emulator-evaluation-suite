"""modify-cluster-monitoring-role-rejected-until-trust-names-monitoring."""
from __future__ import annotations

import json
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-cluster-monitoring-role-rejected-until-trust-names-monitoring"
GROUP = "role-trust"
SERVICES = ["iam", "rds"]

_TAGS = [{"Key": "sim2real", "Value": "enhanced-monitoring-modify"}]
_MONITORING_REFUSAL = (
    "IAM role ARN value is invalid or does not include the required permissions for: "
    "ENHANCED_MONITORING"
)


def _trust_doc(principal: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
            ],
        }
    )


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _new_role(ctx, iam, principal: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-em-modify-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_trust_doc(principal), Tags=_TAGS
    )["Role"]["Arn"]

    def drop() -> None:
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop)
    return name, arn


def _subnet_group(ctx, rds) -> str:
    name = ctx.unique_name("sim2real-em-modify-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="Aurora enhanced monitoring modify subnets",
        SubnetIds=ctx.network().subnet_ids,
        Tags=_TAGS,
    )

    def drop() -> None:
        # The group stays busy until the cluster that used it has finished deleting.
        for attempt in range(10):
            try:
                rds.delete_db_subnet_group(DBSubnetGroupName=name)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "DBSubnetGroupNotFoundFault":
                    return
                if code != "InvalidDBSubnetGroupStateFault":
                    raise
            time.sleep(min(5 * 2**attempt, 60))
        raise AssertionError(f"subnet group {name} still in use after bounded retries")

    ctx.on_cleanup(drop)
    return name


def _cluster(rds, cluster_id: str) -> dict:
    return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]


def _drop_cluster(rds, cluster_id: str) -> None:
    """Delete the cluster and return once a describe no longer finds it."""
    deadline = time.monotonic() + 1200
    pause = 2.0
    while True:
        try:
            rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return
            if code != "InvalidDBClusterStateFault" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    pause = 2.0
    while time.monotonic() < deadline:
        try:
            _cluster(rds, cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
                return
            raise
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    raise AssertionError(f"cluster {cluster_id} was still present after its delete")


def _until(read, ok, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled within {budget_s}s; last {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)




def _password() -> str:
    return "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(24))


def _modify_until_role_visible(rds, cluster_id: str, role_arn: str, interval: int) -> None:
    """ModifyDBCluster, retried only while a fresh IAM trust policy propagates."""
    for attempt in range(8):
        try:
            rds.modify_db_cluster(
                DBClusterIdentifier=cluster_id,
                MonitoringInterval=interval,
                MonitoringRoleArn=role_arn,
                ApplyImmediately=True,
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
        time.sleep(min(2 * 2**attempt, 30))


def _monitoring(rds, cluster_id: str) -> tuple:
    c = _cluster(rds, cluster_id)
    return c["Status"], c.get("MonitoringRoleArn"), c.get("MonitoringInterval")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ModifyDBCluster refuses an Enhanced Monitoring role that monitoring.rds.amazonaws.com cannot
    assume and keeps the cluster's role; after IAM's trust policy names it, the same call applies.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/USER_Monitoring.OS.Enabling.html
    """
    iam = ctx.client("iam")
    rds = ctx.client("rds")

    sng = _subnet_group(ctx, rds)
    _, first_arn = _new_role(ctx, iam, "monitoring.rds.amazonaws.com")
    other_name, other_arn = _new_role(ctx, iam, "lambda.amazonaws.com")
    _, second_arn = _new_role(ctx, iam, "monitoring.rds.amazonaws.com")

    cluster_id = ctx.unique_name("sim2real-em-modify-")
    ctx.on_cleanup(lambda: _drop_cluster(rds, cluster_id))
    for attempt in range(8):
        try:
            rds.create_db_cluster(
                DBClusterIdentifier=cluster_id,
                Engine="aurora-postgresql",
                MasterUsername="monitorowner",
                MasterUserPassword=_password(),
                DBSubnetGroupName=sng,
                MonitoringInterval=60,
                MonitoringRoleArn=first_arn,
                Tags=_TAGS,
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
        time.sleep(min(2 * 2**attempt, 30))
    created = _until(
        lambda: _monitoring(rds, cluster_id), lambda m: m[0] == "available", 900, "cluster"
    )
    assert created[1] == first_arn, "the created cluster does not report its monitoring role"
    assert created[2] == 60, f"MonitoringInterval after create {created[2]!r}"

    # Positive control: a second monitoring-trusted role, created after the refused one, applies.
    _modify_until_role_visible(rds, cluster_id, second_arn, 30)
    settled = _until(
        lambda: _monitoring(rds, cluster_id),
        lambda m: m == ("available", second_arn, 30),
        600,
        "monitoring role change",
    )
    assert settled[2] == 30, f"MonitoringInterval after the control {settled[2]!r}"

    code, message = _refusal(
        lambda: rds.modify_db_cluster(
            DBClusterIdentifier=cluster_id,
            MonitoringInterval=15,
            MonitoringRoleArn=other_arn,
            ApplyImmediately=True,
        )
    )
    assert code == "InvalidParameterValue", f"lambda-trusted role refused with {code!r}: {message!r}"
    assert message == _MONITORING_REFUSAL, f"lambda-trusted role refusal message {message!r}"
    _, role, interval = _monitoring(rds, cluster_id)
    assert role == second_arn, "the refused modify replaced the cluster's monitoring role"
    assert interval == 30, f"the refused modify changed MonitoringInterval to {interval!r}"

    iam.update_assume_role_policy(
        RoleName=other_name, PolicyDocument=_trust_doc("monitoring.rds.amazonaws.com")
    )
    _modify_until_role_visible(rds, cluster_id, other_arn, 15)
    final = _until(
        lambda: _monitoring(rds, cluster_id),
        lambda m: m == ("available", other_arn, 15),
        600,
        "re-trusted monitoring role change",
    )
    assert final[1] == other_arn, "the re-trusted role is not the cluster's monitoring role"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

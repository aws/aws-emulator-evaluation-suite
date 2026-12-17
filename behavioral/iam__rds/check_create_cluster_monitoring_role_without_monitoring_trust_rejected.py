"""create-cluster-monitoring-role-without-monitoring-trust-rejected."""
from __future__ import annotations

import json
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-monitoring-role-without-monitoring-trust-rejected"
GROUP = "role-trust"
SERVICES = ["iam", "rds"]

_TAGS = [{"Key": "sim2real", "Value": "enhanced-monitoring-create"}]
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
    name = ctx.unique_name("sim2real-em-create-")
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
    name = ctx.unique_name("sim2real-em-create-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="Aurora enhanced monitoring create subnets",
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


def _create_until_role_visible(rds, **params) -> dict:
    """CreateDBCluster, retried only while a fresh IAM trust policy propagates."""
    for attempt in range(8):
        try:
            return rds.create_db_cluster(**params)["DBCluster"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
        time.sleep(min(2 * 2**attempt, 30))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateDBCluster with Enhanced Monitoring refuses a role that trusts rds.amazonaws.com but not
    monitoring.rds.amazonaws.com, and creates nothing; the monitoring-trusted twin is created.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/USER_Monitoring.OS.Enabling.html
    """
    iam = ctx.client("iam")
    rds = ctx.client("rds")

    sng = _subnet_group(ctx, rds)
    _, rds_only_arn = _new_role(ctx, iam, "rds.amazonaws.com")
    _, monitoring_arn = _new_role(ctx, iam, "monitoring.rds.amazonaws.com")

    def params(cluster_id: str, role_arn: str) -> dict:
        return dict(
            DBClusterIdentifier=cluster_id,
            Engine="aurora-postgresql",
            MasterUsername="monitorowner",
            MasterUserPassword=_password(),
            DBSubnetGroupName=sng,
            MonitoringInterval=60,
            MonitoringRoleArn=role_arn,
            Tags=_TAGS,
        )

    # Positive control first, so the refused role below has had at least as long to propagate.
    good_id = ctx.unique_name("sim2real-em-create-")
    ctx.on_cleanup(lambda: _drop_cluster(rds, good_id))
    _create_until_role_visible(rds, **params(good_id, monitoring_arn))
    good = _until(lambda: _cluster(rds, good_id), lambda c: c["Status"] == "available", 900, "cluster")
    assert good.get("MonitoringRoleArn") == monitoring_arn, (
        f"created cluster reports MonitoringRoleArn of shape {str(good.get('MonitoringRoleArn'))[:12]!r}"
    )
    assert good.get("MonitoringInterval") == 60, f"MonitoringInterval {good.get('MonitoringInterval')!r}"

    bad_id = ctx.unique_name("sim2real-em-create-")
    # Registered before the call: a target that wrongly accepts it still gets its cluster deleted.
    ctx.on_cleanup(lambda: _drop_cluster(rds, bad_id))
    code, message = _refusal(lambda: rds.create_db_cluster(**params(bad_id, rds_only_arn)))
    assert code == "InvalidParameterValue", f"rds-only role refused with {code!r}: {message!r}"
    assert message == _MONITORING_REFUSAL, f"rds-only role refusal message {message!r}"

    code, message = _refusal(lambda: _cluster(rds, bad_id))
    assert code == "DBClusterNotFoundFault", f"refused cluster read answered {code!r}"
    assert bad_id in message, f"refused cluster read message {message!r} does not name the cluster"

    owned = [
        c["DBClusterIdentifier"]
        for page in rds.get_paginator("describe_db_clusters").paginate(
            Filters=[{"Name": "db-cluster-id", "Values": [good_id, bad_id]}]
        )
        for c in page["DBClusters"]
    ]
    assert owned == [good_id], f"clusters under the two names: {owned!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

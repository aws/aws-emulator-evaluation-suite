"""cluster-lambda-role-rejected-until-trust-names-rds."""
from __future__ import annotations

import json
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-lambda-role-rejected-until-trust-names-rds"
GROUP = "role-trust"
SERVICES = ["iam", "rds"]

_FEATURE = "Lambda"
_TAGS = [{"Key": "sim2real", "Value": "cluster-role-trust"}]
_INTEGRATION_REFUSAL = (
    "IAM role ARN value is invalid or does not include the required permissions for: "
    "AWS_ROLE_INTEGRATION"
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
    name = ctx.unique_name("sim2real-cluster-role-trust-")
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
    name = ctx.unique_name("sim2real-cluster-role-trust-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="Aurora cluster role trust subnets",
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


def _associate_once_trusted(rds, cluster_id: str, role_arn: str) -> None:
    """AddRoleToDBCluster, retried only while a fresh IAM trust policy propagates."""
    for attempt in range(8):
        try:
            rds.add_role_to_db_cluster(
                DBClusterIdentifier=cluster_id, RoleArn=role_arn, FeatureName=_FEATURE
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
        time.sleep(min(2 * 2**attempt, 30))


def _role_entry(rds, cluster_id: str, role_arn: str):
    roles = _cluster(rds, cluster_id).get("AssociatedRoles", [])
    return next((r for r in roles if r["RoleArn"] == role_arn), None)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Aurora PostgreSQL cluster refuses a Lambda-feature role whose trust policy lacks
    rds.amazonaws.com, then accepts that same role once IAM's trust policy is updated to name it;
    associating it again is refused DBClusterRoleAlreadyExists and leaves one AssociatedRoles entry.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/PostgreSQL-Lambda.html
    """
    iam = ctx.client("iam")
    rds = ctx.client("rds")

    sng = _subnet_group(ctx, rds)
    # The role refused below is created first, so it has propagated at least as long as the control.
    other_name, other_arn = _new_role(ctx, iam, "lambda.amazonaws.com")
    _, trusted_arn = _new_role(ctx, iam, "rds.amazonaws.com")

    cluster_id = ctx.unique_name("sim2real-cluster-role-trust-")
    password = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(24))
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        MasterUsername="lambdaowner",
        MasterUserPassword=password,
        DBSubnetGroupName=sng,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _drop_cluster(rds, cluster_id))
    cluster = _until(
        lambda: _cluster(rds, cluster_id), lambda c: c["Status"] == "available", 900, "cluster"
    )

    versions = rds.describe_db_engine_versions(
        Engine="aurora-postgresql", EngineVersion=cluster["EngineVersion"]
    )["DBEngineVersions"]
    features = versions[0].get("SupportedFeatureNames", []) if versions else []
    assert _FEATURE in features, (
        f"engine version {cluster['EngineVersion']!r} lists features {features!r}, not {_FEATURE!r}"
    )

    # Positive control first: the rds-trusted role is accepted and settles ACTIVE.
    _associate_once_trusted(rds, cluster_id, trusted_arn)
    entry = _until(
        lambda: _role_entry(rds, cluster_id, trusted_arn),
        lambda e: e is not None and e.get("Status") == "ACTIVE",
        300,
        "trusted role association",
    )
    assert entry["FeatureName"] == _FEATURE, f"trusted role carries feature {entry!r}"
    rds.remove_role_from_db_cluster(
        DBClusterIdentifier=cluster_id, RoleArn=trusted_arn, FeatureName=_FEATURE
    )
    _until(
        lambda: _role_entry(rds, cluster_id, trusted_arn),
        lambda e: e is None,
        300,
        "trusted role removal",
    )

    # The role trusting only lambda.amazonaws.com was created before the control's role.
    code, message = _refusal(
        lambda: rds.add_role_to_db_cluster(
            DBClusterIdentifier=cluster_id, RoleArn=other_arn, FeatureName=_FEATURE
        )
    )
    assert code == "InvalidParameterValue", f"untrusted role refused with {code!r}: {message!r}"
    assert message == _INTEGRATION_REFUSAL, f"untrusted role refusal message {message!r}"
    assert _role_entry(rds, cluster_id, other_arn) is None, (
        "a refused role still appears in AssociatedRoles"
    )

    iam.update_assume_role_policy(RoleName=other_name, PolicyDocument=_trust_doc("rds.amazonaws.com"))
    _associate_once_trusted(rds, cluster_id, other_arn)
    entry = _until(
        lambda: _role_entry(rds, cluster_id, other_arn),
        lambda e: e is not None and e.get("Status") == "ACTIVE",
        300,
        "re-trusted role association",
    )
    assert entry["FeatureName"] == _FEATURE, f"re-trusted role carries feature {entry!r}"

    code, message = _refusal(
        lambda: rds.add_role_to_db_cluster(
            DBClusterIdentifier=cluster_id, RoleArn=other_arn, FeatureName=_FEATURE
        )
    )
    assert code == "DBClusterRoleAlreadyExists", f"repeat association refused with {code!r}"
    assert other_arn in message and cluster_id in message, (
        f"repeat association message {message!r} names neither the role nor the cluster"
    )
    roles = _cluster(rds, cluster_id).get("AssociatedRoles", [])
    assert [r["RoleArn"] for r in roles] == [other_arn], (
        f"after the repeat, AssociatedRoles holds {len(roles)} entries, expected exactly one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""create-db-cluster-admin-name-leading-digit-rejected."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-db-cluster-admin-name-leading-digit-rejected"
GROUP = "validation"
SERVICES = ["rds"]

# One character under the 8-character minimum: a request whose user name passes is still
# refused, so nothing is created.
SHORT_PASSWORD_LEN = 7


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn()`` gets; a call that goes through fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, expected a refusal: {out!r}")


def _drop_cluster(rds, cluster_id: str):
    """Delete a cluster an accepted request would have made; absent means nothing to undo."""

    def undo() -> None:
        try:
            rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
                raise

    return undo


def _drop_group(rds, name: str):
    def undo() -> None:
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBSubnetGroupNotFoundFault":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDBCluster refuses an admin user name whose first character is a digit
    (InvalidParameterValue), while the same name led by a letter passes that rule.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBCluster.html
    """
    rds = ctx.client("rds")
    cluster_id = ctx.unique_name("sim2real-adm-").lower()
    group = ctx.unique_name("sim2real-adm-sng-").lower()
    password = secrets.token_hex(SHORT_PASSWORD_LEN)[:SHORT_PASSWORD_LEN]
    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real subnet group for refused cluster creates",
        SubnetIds=ctx.network().subnet_ids[:2],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_group(rds, group))
    ctx.on_cleanup(_drop_cluster(rds, cluster_id))

    def create(user: str):
        return lambda: rds.create_db_cluster(
            DBClusterIdentifier=cluster_id,
            Engine="aurora-postgresql",
            MasterUsername=user,
            MasterUserPassword=password,
            DBSubnetGroupName=group,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    got = _refusal(create("7operator"))
    assert got == ("InvalidParameterValue", "Invalid master user name"), (
        f"a digit-led admin name got {got!r}"
    )

    control = _refusal(create("operator7"))
    expected = (
        "InvalidParameterValue",
        "The parameter MasterUserPassword is not a valid password because it is shorter than "
        f"{SHORT_PASSWORD_LEN + 1} characters.",
    )
    assert control == expected, (
        f"the letter-led neighbour should pass the name rule and stop at the short password "
        f"({expected!r}); got {control!r}"
    )

    absent = _refusal(lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id))
    assert absent == ("DBClusterNotFoundFault", f"DBCluster {cluster_id} not found."), (
        f"after two refused creates the cluster read gave {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

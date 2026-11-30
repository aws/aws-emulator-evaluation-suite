"""duplicate-cluster-parameter-group-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "duplicate-cluster-parameter-group-rejected"
GROUP = "reset-idempotency"
SERVICES = ["redshift"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateClusterParameterGroup for the same name is rejected with the exact
    ClusterParameterGroupAlreadyExists message, and the original's user-set overrides survive the
    conflict untouched. After delete, the name is free again.
    """
    rs = ctx.client("redshift")
    group = ctx.unique_name("sim2real-rshealth-pg-")
    rs.create_cluster_parameter_group(
        ParameterGroupName=group, ParameterGroupFamily="redshift-1.0",
        Description="Parameter group for Redshift clusters",
        Tags=[{"Key": "sim2real-check", "Value": CHECK}])
    ctx.on_cleanup(lambda: _delete_quietly(rs, group))
    rs.modify_cluster_parameter_group(ParameterGroupName=group, Parameters=[
        {"ParameterName": "require_ssl", "ParameterValue": "true"}])

    code, message = _error_code(lambda: rs.create_cluster_parameter_group(
        ParameterGroupName=group, ParameterGroupFamily="redshift-2.0", Description="second"))
    assert (code, message) == (
        "ClusterParameterGroupAlreadyExists", f"Parameter group {group} already exists"
    ), (
        f"a second create of {group!r} should be ClusterParameterGroupAlreadyExists with the exact "
        f"message, got {(code, message)!r}"
    )
    groups = rs.describe_cluster_parameter_groups(ParameterGroupName=group)["ParameterGroups"]
    got = [(g["ParameterGroupName"], g["ParameterGroupFamily"], g["Description"]) for g in groups]
    assert got == [(group, "redshift-1.0", "Parameter group for Redshift clusters")], (
        f"the original group must survive the conflict unchanged, got {got!r}"
    )
    user = rs.describe_cluster_parameters(ParameterGroupName=group, Source="user")["Parameters"]
    assert [(p["ParameterName"], p["ParameterValue"]) for p in user] == [("require_ssl", "true")], (
        f"the original overrides must survive the conflict, got {user!r}"
    )

    rs.delete_cluster_parameter_group(ParameterGroupName=group)
    gone_code, _ = _error_code(lambda: rs.describe_cluster_parameter_groups(ParameterGroupName=group))
    assert gone_code == "ClusterParameterGroupNotFound", (
        f"the deleted group must be independently not-found, got {gone_code!r}"
    )
    rs.create_cluster_parameter_group(
        ParameterGroupName=group, ParameterGroupFamily="redshift-2.0", Description="second",
        Tags=[{"Key": "sim2real-check", "Value": CHECK}])
    groups = rs.describe_cluster_parameter_groups(ParameterGroupName=group)["ParameterGroups"]
    assert [(g["ParameterGroupFamily"], g["Description"]) for g in groups] == [
        ("redshift-2.0", "second")], f"after delete the name should be reusable, got {groups!r}"


def _delete_quietly(rs, group: str) -> None:
    from botocore.exceptions import ClientError

    try:
        rs.delete_cluster_parameter_group(ParameterGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ClusterParameterGroupNotFound":
            raise


def _error_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""copy-cluster-parameter-group-onto-existing-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-cluster-parameter-group-onto-existing-name-rejected"
GROUP = "parameter-groups"
SERVICES = ["rds"]

_FAMILY = "aurora-mysql8.0"
_SETTING = ("binlog_format", "ROW")


def _user_settings(rds, name: str) -> dict:
    """The user-set parameters of a DB cluster parameter group, name to value, across all pages."""
    found, marker = {}, None
    while True:
        page = rds.describe_db_cluster_parameters(
            DBClusterParameterGroupName=name, Source="user", **({"Marker": marker} if marker else {})
        )
        found.update({p["ParameterName"]: p.get("ParameterValue") for p in page["Parameters"]})
        marker = page.get("Marker")
        if not marker:
            return found


def _settle(read, ok, budget_s: float):
    """Poll read() until ok(value) holds or budget_s passes; return the last value read."""
    stop_at = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value) or time.monotonic() >= stop_at:
            return value
        time.sleep(2)


def _drop(rds, name: str) -> None:
    """Delete a DB cluster parameter group; one already gone is fine."""
    try:
        rds.delete_db_cluster_parameter_group(DBClusterParameterGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBParameterGroupNotFound":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CopyDBClusterParameterGroup onto a name another group already holds is refused with
    DBParameterGroupAlreadyExists and leaves that group's description and parameters as they were,
    while the same copy under a fresh name carries the source's user-set parameter.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CopyDBClusterParameterGroup.html
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/USER_WorkingWithParamGroups.CopyingCluster.html
    """
    rds = ctx.client("rds")
    left = ctx.time_left()
    wait_s = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    group_arn = re.compile(
        rf"^arn:aws[a-z-]*:rds:{re.escape(ctx.region)}:{re.escape(ctx.account)}:cluster-pg:[a-z0-9-]+$"
    )

    source = ctx.unique_name("sim2real-cpg-src-")
    made = rds.create_db_cluster_parameter_group(
        DBClusterParameterGroupName=source, DBParameterGroupFamily=_FAMILY,
        Description="group copied from",
    )["DBClusterParameterGroup"]
    ctx.on_cleanup(lambda: _drop(rds, source))
    assert group_arn.match(made["DBClusterParameterGroupArn"]), (
        f"CreateDBClusterParameterGroup ARN of unexpected shape: {made['DBClusterParameterGroupArn']!r}"
    )
    rds.modify_db_cluster_parameter_group(
        DBClusterParameterGroupName=source,
        Parameters=[{"ParameterName": _SETTING[0], "ParameterValue": _SETTING[1],
                     "ApplyMethod": "pending-reboot"}],
    )

    holder = ctx.unique_name("sim2real-cpg-held-")
    made = rds.create_db_cluster_parameter_group(
        DBClusterParameterGroupName=holder, DBParameterGroupFamily=_FAMILY,
        Description="group already holding the name",
    )["DBClusterParameterGroup"]
    ctx.on_cleanup(lambda: _drop(rds, holder))
    assert group_arn.match(made["DBClusterParameterGroupArn"]), (
        f"CreateDBClusterParameterGroup ARN of unexpected shape: {made['DBClusterParameterGroupArn']!r}"
    )

    fresh = ctx.unique_name("sim2real-cpg-copy-")
    copied = rds.copy_db_cluster_parameter_group(
        SourceDBClusterParameterGroupIdentifier=source,
        TargetDBClusterParameterGroupIdentifier=fresh,
        TargetDBClusterParameterGroupDescription="copy under a fresh name",
    )["DBClusterParameterGroup"]
    ctx.on_cleanup(lambda: _drop(rds, fresh))
    assert group_arn.match(copied["DBClusterParameterGroupArn"]), (
        f"CopyDBClusterParameterGroup ARN of unexpected shape: {copied['DBClusterParameterGroupArn']!r}"
    )
    assert copied["DBClusterParameterGroupName"] == fresh, (
        f"the copy is named {copied['DBClusterParameterGroupName']!r}, expected the requested name"
    )
    carried = _settle(lambda: _user_settings(rds, fresh),
                      lambda s: s.get(_SETTING[0]) == _SETTING[1], wait_s)
    assert carried.get(_SETTING[0]) == _SETTING[1], (
        f"the fresh copy's user-set {_SETTING[0]} is {carried.get(_SETTING[0])!r}, "
        f"expected {_SETTING[1]!r} from the source"
    )

    try:
        rds.copy_db_cluster_parameter_group(
            SourceDBClusterParameterGroupIdentifier=source,
            TargetDBClusterParameterGroupIdentifier=holder,
            TargetDBClusterParameterGroupDescription="copy onto a taken name",
        )
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    else:
        raise AssertionError("a copy onto a name another group holds was accepted")
    assert err["Code"] == "DBParameterGroupAlreadyExists", (
        f"copy onto a taken name: expected DBParameterGroupAlreadyExists, got {err['Code']!r}"
    )
    assert status == 400, f"copy onto a taken name: expected HTTP 400, got {status}"
    template = err["Message"].replace(holder, "<name>")
    assert template == "Cluster Parameter group <name> already exists", (
        f"copy onto a taken name: message template {template!r} does not name the held group"
    )

    kept = rds.describe_db_cluster_parameter_groups(
        DBClusterParameterGroupName=holder)["DBClusterParameterGroups"]
    assert [g["Description"] for g in kept] == ["group already holding the name"], (
        f"after the refusal the held group's description is {[g['Description'] for g in kept]!r}"
    )
    untouched = _user_settings(rds, holder)
    assert untouched == {}, f"after the refusal the held group has user-set parameters {untouched!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

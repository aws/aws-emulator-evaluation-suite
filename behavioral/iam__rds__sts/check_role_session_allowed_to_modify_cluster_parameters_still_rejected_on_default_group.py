"""role-session-allowed-to-modify-cluster-parameters-still-rejected-on-default-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-session-allowed-to-modify-cluster-parameters-still-rejected-on-default-group"
GROUP = "parameter-groups"
SERVICES = ["iam", "rds", "sts"]

_FAMILY = "aurora-postgresql16"
_DEFAULT_GROUP = f"default.{_FAMILY}"  # AWS-owned default group of the family
_PARAM = "rds.force_ssl"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _param(rds, group: str) -> dict:
    """The parameter's row in ``group``, read through every page."""
    pages = rds.get_paginator("describe_db_cluster_parameters").paginate(
        DBClusterParameterGroupName=group)
    rows = [p for page in pages for p in page["Parameters"] if p["ParameterName"] == _PARAM]
    assert len(rows) == 1, f"{group!r} lists {len(rows)} rows for {_PARAM!r}, expected 1"
    return rows[0]


def _change(value: str) -> list:
    return [{"ParameterName": _PARAM, "ParameterValue": value, "ApplyMethod": "immediate"}]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role session whose policy allows ModifyDBClusterParameterGroup on every group changes its own
    cluster parameter group, yet the same change to the family's default group is refused and the
    default value stays as it was.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_WorkingWithParamGroups.ModifyingCluster.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    rds = ctx.client("rds")

    role = ctx.unique_name("sim2real-xsvc-pgmod-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["rds:ModifyDBClusterParameterGroup", "rds:DescribeDBClusterParameters"],
        "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="modify-any-cluster-pg",
                        PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="modify-any-cluster-pg"),
        "NoSuchEntity"))

    own = ctx.unique_name("sim2real-xsvc-cpg-")
    rds.create_db_cluster_parameter_group(
        DBClusterParameterGroupName=own, DBParameterGroupFamily=_FAMILY,
        Description="sim2real cluster parameter group", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: rds.delete_db_cluster_parameter_group(DBClusterParameterGroupName=own),
        "DBParameterGroupNotFound"))

    default_before = _param(rds, _DEFAULT_GROUP)
    own_before = _param(rds, own)
    assert own_before.get("ParameterValue") == default_before.get("ParameterValue"), (
        f"a new group's {_PARAM} is {own_before.get('ParameterValue')!r}, the default group's "
        f"{default_before.get('ParameterValue')!r}")
    new_value = "0" if default_before.get("ParameterValue") != "0" else "1"

    creds = None
    for attempt in range(10):  # the role's trust policy propagates within a bounded delay
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="pg-editor",
                                DurationSeconds=900)["Credentials"]
            creds = {"aws_access_key_id": c["AccessKeyId"],
                     "aws_secret_access_key": c["SecretAccessKey"],
                     "aws_session_token": c["SessionToken"]}
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    rds_as_role = ctx.client("rds", creds=creds)

    done = None
    for attempt in range(10):  # a new session and its role policy take a moment to be honoured
        try:
            done = rds_as_role.modify_db_cluster_parameter_group(
                DBClusterParameterGroupName=own, Parameters=_change(new_value))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "InvalidClientTokenId") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert done["DBClusterParameterGroupName"] == own, (
        f"modifying the own group answered for {done['DBClusterParameterGroupName']!r}")
    own_after = _param(rds, own)
    assert (own_after.get("ParameterValue"), own_after.get("Source")) == (new_value, "user"), (
        f"own group's {_PARAM} reads {own_after!r}, expected value {new_value!r} from source 'user'")

    got = _refusal(lambda: rds_as_role.modify_db_cluster_parameter_group(
        DBClusterParameterGroupName=_DEFAULT_GROUP, Parameters=_change(new_value)))
    assert got == ("InvalidParameterValue", "Cannot modify a default parameter group."), (
        f"modifying {_DEFAULT_GROUP!r} with an allowing role policy answered {got!r}")

    default_after = _param(rds, _DEFAULT_GROUP)
    assert (default_after.get("ParameterValue"), default_after.get("Source")) == (
        default_before.get("ParameterValue"), default_before.get("Source")), (
        f"the refused change still altered the default group: before {default_before!r}, "
        f"after {default_after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

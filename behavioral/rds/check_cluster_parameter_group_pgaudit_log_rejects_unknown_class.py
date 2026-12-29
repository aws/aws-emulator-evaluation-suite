"""cluster-parameter-group-pgaudit-log-rejects-unknown-class."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-parameter-group-pgaudit-log-rejects-unknown-class"
GROUP = "parameter-groups"
SERVICES = ["rds"]

_ENGINE = "aurora-postgresql"
_PARAM = "pgaudit.log"
_LABEL = [{"Key": "sim2real", "Value": CHECK}]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {result!r}")


def _drop_group(rds, name):
    try:
        rds.delete_db_cluster_parameter_group(DBClusterParameterGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBParameterGroupNotFound":
            raise


def _user_values(rds, name):
    """Every parameter the customer set on the group, by name -> value."""
    out = {}
    pages = rds.get_paginator("describe_db_cluster_parameters").paginate(
        DBClusterParameterGroupName=name, Source="user")
    for page in pages:
        for p in page["Parameters"]:
            out[p["ParameterName"]] = p.get("ParameterValue")
    return out


def _allowed(rds, name):
    """The AllowedValues the group's own listing publishes for the parameter."""
    pages = rds.get_paginator("describe_db_cluster_parameters").paginate(
        DBClusterParameterGroupName=name)
    for page in pages:
        for p in page["Parameters"]:
            if p["ParameterName"] == _PARAM:
                return p.get("AllowedValues")
    raise AssertionError(f"the {name!r} group lists no {_PARAM} parameter")


def _set(rds, name, value):
    return rds.modify_db_cluster_parameter_group(
        DBClusterParameterGroupName=name,
        Parameters=[{"ParameterName": _PARAM, "ParameterValue": value,
                     "ApplyMethod": "immediate"}],
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """pgaudit.log in an Aurora PostgreSQL cluster parameter group takes only its documented
    statement classes: "roles" is refused and leaves the group unchanged, while "role" is kept.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Appendix.PostgreSQL.CommonDBATasks.pgaudit.reference.html
    """
    rds = ctx.client("rds")
    versions = rds.describe_db_engine_versions(
        Engine=_ENGINE, DefaultOnly=True)["DBEngineVersions"]
    assert versions, f"no default {_ENGINE} engine version is offered in {ctx.region}"
    family = versions[0]["DBParameterGroupFamily"]

    name = ctx.unique_name("sim2real-pgaudit-cpg-").lower()
    created = rds.create_db_cluster_parameter_group(
        DBClusterParameterGroupName=name, DBParameterGroupFamily=family,
        Description="sim2real pgaudit statement classes", Tags=_LABEL,
    )["DBClusterParameterGroup"]
    ctx.on_cleanup(lambda: _drop_group(rds, name))
    assert created["DBClusterParameterGroupName"] == name, f"created group answered {created!r}"

    allowed = _allowed(rds, name)
    assert allowed and "role" in allowed.split(","), (
        f"{_PARAM} must list the role class among its allowed values; got {allowed!r}"
    )

    bad = "roles"
    code, message = _refusal(lambda: _set(rds, name, bad))
    assert code == "InvalidParameterValue", (
        f"{_PARAM}={bad!r} must be refused with InvalidParameterValue; got {code!r}: {message!r}"
    )
    expected = f"Invalid parameter value: {bad} for: {_PARAM} allowed values are: {allowed}"
    assert message == expected, f"refusal message {message!r}, expected {expected!r}"

    after_refusal = _user_values(rds, name)
    assert _PARAM not in after_refusal, (
        f"the refused value must not be stored; the group's own parameters are {after_refusal!r}"
    )

    good = "role"
    answered = _set(rds, name, good)
    assert answered["DBClusterParameterGroupName"] == name, f"modify answered {answered!r}"
    stored = _user_values(rds, name)
    for _ in range(10):  # a just-modified group can take a moment to list its new value
        if stored.get(_PARAM) == good:
            break
        time.sleep(2)
        stored = _user_values(rds, name)
    assert stored.get(_PARAM) == good, (
        f"{_PARAM}={good!r} must be stored on the group; its own parameters are {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

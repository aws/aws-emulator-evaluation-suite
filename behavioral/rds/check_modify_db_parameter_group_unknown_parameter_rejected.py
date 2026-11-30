"""modify-db-parameter-group-unknown-parameter-rejected."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-db-parameter-group-unknown-parameter-rejected"
GROUP = "parameter-groups"
SERVICES = ['rds']


# ===== helpers (self-contained) =====
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)


# ===== end helpers =====


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyDBParameterGroup naming a parameter the family does not define is refused with
    InvalidParameterValue naming it, and the group gains no such user parameter.
    """
    rds = ctx.client("rds")
    family = rds.describe_db_engine_versions(Engine="postgres", DefaultOnly=True)[
        "DBEngineVersions"][0]["DBParameterGroupFamily"]
    name = ctx.unique_name("sim2real-behav-pg-")
    rds.create_db_parameter_group(DBParameterGroupName=name, DBParameterGroupFamily=family,
                                  Description="sim2real unknown parameter", Tags=_TAGS)
    ctx.on_cleanup(lambda: rds.delete_db_parameter_group(DBParameterGroupName=name))
    bogus = "sim2real_no_such_parameter"
    try:
        result = rds.modify_db_parameter_group(DBParameterGroupName=name, Parameters=[
            {"ParameterName": bogus, "ParameterValue": "1", "ApplyMethod": "immediate"}])
    except ClientError as exc:
        err = exc.response["Error"]
    else:
        raise AssertionError(f"ModifyDBParameterGroup accepted unknown parameter {bogus!r}: {result!r}")
    assert err["Code"] == "InvalidParameterValue", f"unknown parameter refused with {err!r}"
    assert err.get("Message") == f"Could not find parameter with name: {bogus}", (
        f"unexpected refusal message {err.get('Message')!r}")
    names = {p["ParameterName"]
             for page in rds.get_paginator("describe_db_parameters").paginate(
                 DBParameterGroupName=name, Source="user")
             for p in page["Parameters"]}
    assert bogus not in names, f"the refused parameter was stored anyway: user parameters {sorted(names)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

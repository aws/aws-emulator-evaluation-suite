"""neptune-parameter-group-listed-as-rds-pg-never-as-own-type."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "neptune-parameter-group-listed-as-rds-pg-never-as-own-type"
GROUP = "type-aliasing"
SERVICES = ["neptune", "resource-explorer-2"]

_NO_INDEX = ("ResourceNotFoundException", "No index found for the account.")
_REPORTED_TYPE = "rds:pg"
_ACTUAL_TYPE = "neptune:dbparametergroup"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _until(fn, done, timeout_s):
    """Poll ``fn()`` every 2 s until ``done(result)``; raise past the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def _budget(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 90.0))


def _index_state(rex):
    """GetIndex's State, or None when the Region has never held an index."""
    try:
        return rex.get_index()["State"]
    except ClientError as exc:
        if (exc.response["Error"]["Code"], exc.response["Error"].get("Message")) == _NO_INDEX:
            return None
        raise


def _rows_for(rex, view_arn, filter_string, arn):
    """Every ListResources row for ``arn`` through ``view_arn`` under ``filter_string``."""
    rows, token = [], None
    while True:
        page = rex.list_resources(ViewArn=view_arn, Filters={"FilterString": filter_string},
                                  MaxResults=100, **({"NextToken": token} if token else {}))
        assert page["ViewArn"] == view_arn, f"ListResources answered through {page['ViewArn']!r}"
        rows.extend(r for r in page["Resources"] if r["Arn"] == arn)
        token = page.get("NextToken")
        if not token:
            return rows


def _create_index(ctx, rex):
    """A LOCAL index of the check's own; its cleanup waits until it reads DELETED."""
    prior = _index_state(rex)
    assert prior in (None, "DELETED"), f"the Region already holds a live index: {prior!r}"
    arn = rex.create_index(Tags={"sim2real": CHECK})["Arn"]

    def _drop():
        try:
            rex.delete_index(Arn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _until(lambda: _index_state(rex), lambda s: s in (None, "DELETED"), 180.0)

    ctx.on_cleanup(_drop)
    assert re.fullmatch(
        rf"arn:[^:]+:resource-explorer-2:{re.escape(ctx.region)}:{ctx.account}:index/{_UUID}",
        arn), f"CreateIndex returned {arn!r}"
    _until(lambda: rex.get_index()["State"], lambda s: s == "ACTIVE", _budget(ctx, 300.0))


def _delete_view(rex, arn):
    try:
        rex.delete_view(ViewArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_group(neptune, name):
    try:
        neptune.delete_db_parameter_group(DBParameterGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBParameterGroupNotFound":
            raise


@tags("axis:negative-delivery", "cap:c2", "concern:representation", "plane:control",
      "resource:account-singleton:resource-explorer-index")
def run(ctx) -> None:
    """Resource Explorer lists a Neptune DB parameter group as rds:pg, the type its ARN shares.

    Once rds:pg and service:rds list it, neptune:dbparametergroup and service:neptune do not.
    Reference: https://docs.aws.amazon.com/resource-explorer/latest/userguide/supported-resource-types.html
    """
    neptune = ctx.client("neptune")
    rex = ctx.client("resource-explorer-2")

    _create_index(ctx, rex)
    view_name = ctx.unique_name("sim2real-xsvc-rexnpg-")
    view_arn = rex.create_view(ViewName=view_name, Tags={"sim2real": CHECK})["View"]["ViewArn"]
    ctx.on_cleanup(lambda: _delete_view(rex, view_arn))
    assert re.fullmatch(
        rf"arn:[^:]+:resource-explorer-2:{re.escape(ctx.region)}:{ctx.account}:view/"
        rf"{re.escape(view_name)}/{_UUID}", view_arn), f"CreateView returned {view_arn!r}"

    versions = neptune.describe_db_engine_versions(Engine="neptune", DefaultOnly=True)
    families = {v["DBParameterGroupFamily"] for v in versions["DBEngineVersions"]}
    assert len(families) == 1, f"the default Neptune engine version names families {families!r}"
    family = families.pop()

    name = ctx.unique_name("sim2real-xsvc-rexnpg-").lower()
    group = neptune.create_db_parameter_group(
        DBParameterGroupName=name, DBParameterGroupFamily=family,
        Description="sim2real parameter group for type reporting",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DBParameterGroup"]
    ctx.on_cleanup(lambda: _delete_group(neptune, name))
    arn = group["DBParameterGroupArn"]
    described = neptune.describe_db_parameter_groups(DBParameterGroupName=name)
    listed = [(g["DBParameterGroupArn"], g["DBParameterGroupFamily"])
              for g in described["DBParameterGroups"]]
    assert listed == [(arn, family)], f"DescribeDBParameterGroups read {listed!r}"
    partition = arn.split(":")[1]
    assert arn == f"arn:{partition}:rds:{ctx.region}:{ctx.account}:pg:{name}", (
        f"the Neptune parameter group ARN {arn!r} is not in the shared rds pg form"
    )

    own_type = f"resourcetype:{_ACTUAL_TYPE}"
    # Control: the shared type lists the group through the check's own view.
    rows = _until(lambda: _rows_for(rex, view_arn, f"resourcetype:{_REPORTED_TYPE}", arn), bool,
                  _budget(ctx, 420.0))
    got = sorted({(r["ResourceType"], r["Service"], r["Region"], r["OwningAccountId"])
                  for r in rows})
    assert got == [(_REPORTED_TYPE, "rds", ctx.region, ctx.account)], (
        f"rows for the Neptune parameter group read {got!r}"
    )

    # With the group indexed, its own type still lists nothing for it, and the control holds.
    late = _rows_for(rex, view_arn, own_type, arn)
    assert late == [], f"{own_type} lists the indexed group: {late!r}"
    # Index reads are eventually consistent: a later read may briefly miss the row again.
    again = _until(lambda: _rows_for(rex, view_arn, f"resourcetype:{_REPORTED_TYPE}", arn),
                   bool, _budget(ctx, 120.0))
    assert {r["ResourceType"] for r in again} == {_REPORTED_TYPE}, f"later rows read {again!r}"
    # Control for the service filter form: service:rds lists the group.
    by_rds = _until(lambda: _rows_for(rex, view_arn, "service:rds", arn), bool,
                    _budget(ctx, 120.0))
    assert {(r["ResourceType"], r["Service"]) for r in by_rds} == {(_REPORTED_TYPE, "rds")}, (
        f"service:rds rows read {by_rds!r}"
    )
    by_service = _rows_for(rex, view_arn, "service:neptune", arn)
    assert by_service == [], f"service:neptune lists the group: {by_service!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""duckdb-workgroup-reserved-names-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "duckdb-workgroup-reserved-names-rejected"
GROUP = "workgroups"
SERVICES = ["athena"]

# The three reserved engine names, each sent in mixed, lower and upper case.
_RESERVED = ["DuckDB", "duckdb", "DUCKDB", "Athena-DuckDB", "athena-duckdb", "ATHENA-DUCKDB",
             "AthenaDuckDB", "athenaduckdb", "ATHENADUCKDB"]
_DUCKDB = {"EngineVersion": {"SelectedEngineVersion": "DuckDB"},
           "PublishCloudWatchMetricsEnabled": False}


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _workgroup_names(athena) -> set[str]:
    names, token = set(), None
    while True:
        page = athena.list_work_groups(**({"NextToken": token} if token else {}))
        names |= {w["Name"] for w in page["WorkGroups"]}
        token = page.get("NextToken")
        if not token:
            return names


def _drop(athena, name: str):
    """Delete a workgroup an accepting target created under a reserved name."""

    def undo() -> None:
        if name in _workgroup_names(athena):
            athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DuckDB workgroup cannot be named duckdb, athena-duckdb or athenaduckdb in lower, upper or
    mixed case, and each refused name reads back absent, while a unique name containing the same
    word is accepted and runs on DuckDB.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/duckdb-workgroups.html
    """
    athena = ctx.client("athena")
    control = ctx.unique_name("sim2real-duckdb-named-")
    athena.create_work_group(Name=control, Configuration=_DUCKDB,
                             Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=control, RecursiveDeleteOption=True))
    engine = athena.get_work_group(WorkGroup=control)["WorkGroup"]["Configuration"]["EngineVersion"]
    assert engine.get("EffectiveEngineVersion") == "DuckDB", (
        f"the control workgroup reports engine {engine!r}, expected DuckDB"
    )

    for name in _RESERVED:
        ctx.on_cleanup(_drop(athena, name))
        got = _refusal(lambda n=name: athena.create_work_group(
            Name=n, Configuration=_DUCKDB, Tags=[{"Key": "sim2real", "Value": CHECK}]))
        expected = ("InvalidRequestException", "WorkGroup name is not supported")
        assert got == expected, f"creating workgroup {name!r}: expected {expected!r}, got {got!r}"

        missing = _refusal(lambda n=name: athena.get_work_group(WorkGroup=n))
        assert missing == ("InvalidRequestException", "WorkGroup is not found."), (
            f"after the refused create, GetWorkGroup {name!r} answered {missing!r}"
        )

    names = _workgroup_names(athena)
    assert control in names, "the control workgroup is missing from ListWorkGroups"
    taken = sorted(n for n in names if n.lower() in {r.lower() for r in _RESERVED})
    assert not taken, f"ListWorkGroups holds reserved names {taken!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

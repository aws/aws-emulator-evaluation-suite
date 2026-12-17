"""data-quality-ruleset-deleted-then-name-reused-holds-only-the-new-rules."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-quality-ruleset-deleted-then-name-reused-holds-only-the-new-rules"
GROUP = "data-quality"
SERVICES = ["glue"]

_OLD_RULES = 'Rules = [ IsComplete "order_id", RowCount > 10 ]'
_NEW_RULES = 'Rules = [ ColumnCount = 2 ]'


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it returned {got!r}")


def _listed(glue, name: str) -> bool:
    """Whether ListDataQualityRulesets names ``name`` on any page."""
    token = None
    while True:
        page = glue.list_data_quality_rulesets(**({"NextToken": token} if token else {}))
        if any(r["Name"] == name for r in page["Rulesets"]):
            return True
        token = page.get("NextToken")
        if not token:
            return False


def _until(ctx, probe, want, what: str):
    """Re-read ``probe()`` until it equals ``want``, bounded by the check's remaining time."""
    left = ctx.time_left() or 90.0
    deadline = time.monotonic() + max(15.0, min(90.0, left - 30.0))
    while True:
        got = probe()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {got!r}, wanted {want!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A deleted ruleset is refused by GetDataQualityRuleset and a second delete; recreating its
    name yields a ruleset with only the new rules, description and no target table.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_DeleteDataQualityRuleset.html
    """
    glue = ctx.client("glue")
    database = ctx.unique_name("sim2real_dqreuse_db_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database, "Description": "sim2real"})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database),
                             "EntityNotFoundException"))
    table = "orders"
    glue.create_table(DatabaseName=database, TableInput={
        "Name": table, "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {"Columns": [{"Name": "order_id", "Type": "string"},
                                          {"Name": "amount", "Type": "double"}]},
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=database, Name=table),
                             "EntityNotFoundException"))

    name = ctx.unique_name("sim2real-dqreuse-")
    glue.create_data_quality_ruleset(
        Name=name, Description="orders completeness", Ruleset=_OLD_RULES,
        TargetTable={"TableName": table, "DatabaseName": database},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_data_quality_ruleset(Name=name),
                             "EntityNotFoundException"))
    before = glue.get_data_quality_ruleset(Name=name)
    assert (before["Ruleset"], before["Description"], before["TargetTable"]["TableName"]) == (
        _OLD_RULES, "orders completeness", table
    ), f"the first ruleset reads back as {before!r}"

    glue.delete_data_quality_ruleset(Name=name)
    gone = f"Cannot find Data Quality Ruleset in account {ctx.account} with name {name}"
    read = _refusal(lambda: glue.get_data_quality_ruleset(Name=name))
    assert read == ("EntityNotFoundException", gone), f"reading the deleted ruleset gave {read!r}"
    again = _refusal(lambda: glue.delete_data_quality_ruleset(Name=name))
    assert again == ("EntityNotFoundException", gone), f"deleting it a second time gave {again!r}"
    _until(ctx, lambda: _listed(glue, name), False, "ListDataQualityRulesets still names it")

    glue.create_data_quality_ruleset(
        Name=name, Description="column shape", Ruleset=_NEW_RULES, Tags={"sim2real": CHECK},
    )
    after = glue.get_data_quality_ruleset(Name=name)
    assert after["Ruleset"] == _NEW_RULES, f"the recreated ruleset holds {after['Ruleset']!r}"
    assert after["Description"] == "column shape", (
        f"the recreated ruleset describes itself as {after.get('Description')!r}"
    )
    assert "TargetTable" not in after, (
        f"the recreated ruleset inherited target table {after['TargetTable']!r}"
    )
    _until(ctx, lambda: _listed(glue, name), True, "ListDataQualityRulesets never names it again")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""intermediate-table-custom-rule-lifecycle-reflected-on-table."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intermediate-table-custom-rule-lifecycle-reflected-on-table"
GROUP = "analysis-rules"
SERVICES = ["cleanrooms"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_GONE = ("ResourceNotFoundException",)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, int, str]:
    """The (code, HTTP status, message) ``fn`` is refused with; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""))
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _expect_rule_not_found(refusal: tuple[str, int, str], what: str) -> None:
    """A missing CUSTOM rule is a 404 ResourceNotFoundException naming the table id between fixed text."""
    code, status, msg = refusal
    assert (code, status) == ("ResourceNotFoundException", 404), f"{what} gave {(code, status)!r}"
    assert msg.startswith("No such analysis rule with intermediateTableId: ") and msg.endswith(
        " and type Custom"), f"{what} gave message {msg!r}"


def _until(read, ok, what: str, budget_s: float):
    """Poll ``read()`` until ``ok(value)`` holds; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _summaries(cr, membership_id: str) -> dict:
    found = {}
    token = None
    while True:
        kw = {"membershipIdentifier": membership_id, "maxResults": 100}
        if token:
            kw["nextToken"] = token
        page = cr.list_intermediate_tables(**kw)
        for s in page["intermediateTableSummaries"]:
            found[s["id"]] = s
        token = page.get("nextToken")
        if not token:
            return found


def _drop_collaboration(cr, collaboration: str) -> None:
    """Delete the collaboration; AWS reports one already gone as AccessDenied 'No such collaboration'."""
    try:
        cr.delete_collaboration(collaborationIdentifier=collaboration)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err.get("Message")) == (
                "AccessDeniedException", f"No such collaboration: {collaboration}"):
            return
        raise


def _close_collaboration(cr, collaboration: str, membership: str, budget_s: float) -> None:
    """The creator leaves by deleting the collaboration; wait until the membership is no longer ACTIVE."""
    _drop_collaboration(cr, collaboration)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = cr.get_membership(membershipIdentifier=membership)["membership"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status != "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"membership still ACTIVE {budget_s:.0f}s after its collaboration was deleted")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CUSTOM rule on an intermediate table shows on the table's Get and List reads while it exists,
    an update replaces its policy, and once deleted the rule reads not found and leaves the table.
    """
    cr = ctx.client("cleanrooms")
    budget = max(30.0, min(120.0, ctx.time_left() / 4))
    caller = ctx.client("sts").get_caller_identity()["Account"]

    collab = cr.create_collaboration(
        name=ctx.unique_name("sim2real-itrule-collab-"),
        description="intermediate table rule lifecycle",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="owner",
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]
    collab_id = collab["id"]
    ctx.on_cleanup(lambda c=collab_id: _drop_collaboration(cr, c))
    assert _UUID.match(collab_id), f"collaboration id {collab_id!r} is not a UUID"

    membership = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK}
    )["membership"]
    membership_id = membership["id"]
    ctx.on_cleanup(lambda c=collab_id, m=membership_id: _close_collaboration(cr, c, m, 120.0))
    assert _UUID.match(membership_id), f"membership id {membership_id!r} is not a UUID"

    table_name = ctx.unique_name("sim2real_itrule_t").replace("-", "_")
    table = cr.create_intermediate_table(
        membershipIdentifier=membership_id,
        name=table_name,
        populationAnalysisConfiguration={"sqlParameters": {"queryString": "SELECT one FROM source_rows"}},
        retentionInDays=1,
        tags={"sim2real": CHECK},
    )["intermediateTable"]
    table_id = table["id"]
    ctx.on_cleanup(_teardown(
        lambda m=membership_id, t=table_id: cr.delete_intermediate_table(
            membershipIdentifier=m, intermediateTableIdentifier=t), *_GONE))
    assert _UUID.match(table_id), f"intermediate table id {table_id!r} is not a UUID"
    assert table["status"] == "CREATED", f"a new intermediate table is {table['status']!r}, expected CREATED"
    assert not table.get("analysisRuleTypes"), (
        f"a new intermediate table already lists rule types {table.get('analysisRuleTypes')!r}"
    )
    table_arn_shape = re.compile(
        rf"^arn:aws:cleanrooms:{re.escape(ctx.region)}:{caller}:membership/{membership_id}"
        rf"/intermediatetable/{table_id}$"
    )
    assert table_arn_shape.match(table["arn"]), f"intermediate table ARN has shape {table['arn']!r}"

    ids = {"membershipIdentifier": membership_id, "intermediateTableIdentifier": table_id}
    first = {"v1": {"custom": {"allowedAnalyses": ["ANY_QUERY"], "allowedAnalysisProviders": [caller]}}}
    created = cr.create_intermediate_table_analysis_rule(
        **ids, analysisRuleType="CUSTOM", analysisRulePolicy=first
    )["analysisRule"]
    ctx.on_cleanup(_teardown(
        lambda: cr.delete_intermediate_table_analysis_rule(**ids, analysisRuleType="CUSTOM"), *_GONE))
    assert created["intermediateTableIdentifier"] == table_id, (
        f"rule names table {created['intermediateTableIdentifier']!r}, not the one it was created on"
    )
    assert created["intermediateTableArn"] == table["arn"], "rule's table ARN differs from the table's own ARN"
    assert created["analysisRuleType"] == "CUSTOM", f"rule type {created['analysisRuleType']!r}"
    assert created["analysisRulePolicy"] == first, f"created policy echoed as {created['analysisRulePolicy']!r}"

    on_table = _until(
        lambda: cr.get_intermediate_table(**ids)["intermediateTable"],
        lambda t: t.get("analysisRuleTypes") == ["CUSTOM"],
        "GetIntermediateTable listing the CUSTOM rule", budget,
    )
    assert on_table["status"] == "CREATED", f"attaching a rule moved the table to {on_table['status']!r}"
    listed = _until(
        lambda: _summaries(cr, membership_id).get(table_id, {}),
        lambda s: s.get("analysisRuleTypes") == ["CUSTOM"],
        "ListIntermediateTables listing the CUSTOM rule", budget,
    )
    assert listed["name"] == table_name, f"listed table name {listed['name']!r}, expected {table_name!r}"

    second = {"v1": {"custom": {
        "allowedAnalyses": ["ANY_QUERY"],
        "allowedAnalysisProviders": [caller],
        "additionalAnalyses": "NOT_ALLOWED",
        "allowedResultReceivers": [caller],
    }}}
    updated = cr.update_intermediate_table_analysis_rule(
        **ids, analysisRuleType="CUSTOM", analysisRulePolicy=second
    )["analysisRule"]
    assert updated["analysisRulePolicy"] == second, f"update echoed {updated['analysisRulePolicy']!r}"
    assert updated["createTime"] == created["createTime"], (
        f"update changed createTime from {created['createTime']!r} to {updated['createTime']!r}"
    )
    assert updated["updateTime"] >= created["updateTime"], (
        f"updateTime went back from {created['updateTime']!r} to {updated['updateTime']!r}"
    )
    read = _until(
        lambda: cr.get_intermediate_table_analysis_rule(**ids, analysisRuleType="CUSTOM")["analysisRule"],
        lambda r: r["analysisRulePolicy"] == second,
        "GetIntermediateTableAnalysisRule returning the updated policy", budget,
    )
    assert read["intermediateTableIdentifier"] == table_id, "Get returned another table's rule"

    cr.delete_intermediate_table_analysis_rule(**ids, analysisRuleType="CUSTOM")
    gone = _until(
        lambda: _refusal(lambda: cr.get_intermediate_table_analysis_rule(**ids, analysisRuleType="CUSTOM")),
        lambda r: r[0] == "ResourceNotFoundException",
        "GetIntermediateTableAnalysisRule refusing the deleted rule", budget,
    )
    _expect_rule_not_found(gone, "reading the deleted rule")
    stripped = _until(
        lambda: cr.get_intermediate_table(**ids)["intermediateTable"],
        lambda t: not t.get("analysisRuleTypes"),
        "GetIntermediateTable dropping the deleted rule", budget,
    )
    assert stripped["id"] == table_id, "the table itself is gone after deleting only its rule"
    unlisted = _until(
        lambda: _summaries(cr, membership_id).get(table_id, {}),
        lambda s: "id" in s and not s.get("analysisRuleTypes"),
        "ListIntermediateTables dropping the deleted rule", budget,
    )
    assert unlisted["name"] == table_name, f"listed table name {unlisted['name']!r}, expected {table_name!r}"
    _expect_rule_not_found(
        _refusal(lambda: cr.update_intermediate_table_analysis_rule(
            **ids, analysisRuleType="CUSTOM", analysisRulePolicy=first)),
        "updating the deleted rule",
    )

    again = cr.create_intermediate_table_analysis_rule(
        **ids, analysisRuleType="CUSTOM", analysisRulePolicy=first
    )["analysisRule"]
    assert again["analysisRulePolicy"] == first, f"re-created rule echoed {again['analysisRulePolicy']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

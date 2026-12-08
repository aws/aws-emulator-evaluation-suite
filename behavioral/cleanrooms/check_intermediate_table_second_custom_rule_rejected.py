"""intermediate-table-second-custom-rule-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intermediate-table-second-custom-rule-rejected"
GROUP = "analysis-rules"
SERVICES = ["cleanrooms"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_MISSING = ("ResourceNotFoundException",)


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; any error other than the given not-found codes propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, int, str]:
    """Code, HTTP status and message of the refusal ``fn`` draws; raises if ``fn`` is accepted."""
    try:
        accepted = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""))
    raise AssertionError(f"the call was expected to be refused but returned {accepted!r}")


def _rule_policy(cr, ids: dict, want: dict, budget_s: float) -> dict:
    """The stored rule policy once it reads ``want``; raises with the last policy on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        policy = cr.get_intermediate_table_analysis_rule(**ids, analysisRuleType="CUSTOM")[
            "analysisRule"]["analysisRulePolicy"]
        if policy == want:
            return policy
        if time.monotonic() > deadline:
            raise AssertionError(f"rule policy never read {want!r} in {budget_s:.0f}s; last {policy!r}")
        time.sleep(2)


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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An intermediate table holds one CUSTOM rule: a second create is refused and leaves the first
    rule's policy in place, and after the first rule is deleted the same create succeeds.
    """
    cr = ctx.client("cleanrooms")
    budget = max(30.0, min(120.0, ctx.time_left() / 4))
    me = ctx.client("sts").get_caller_identity()["Account"]

    collaboration_id = cr.create_collaboration(
        name=ctx.unique_name("sim2real-itdup-collab-"),
        description="one custom rule per intermediate table",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="analyst",
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]["id"]
    ctx.on_cleanup(lambda c=collaboration_id: _drop_collaboration(cr, c))
    assert _UUID.match(collaboration_id), f"collaboration id {collaboration_id!r} is not a UUID"

    member_id = cr.create_membership(
        collaborationIdentifier=collaboration_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK}
    )["membership"]["id"]
    ctx.on_cleanup(lambda c=collaboration_id, m=member_id: _close_collaboration(cr, c, m, 120.0))
    assert _UUID.match(member_id), f"membership id {member_id!r} is not a UUID"

    itable_id = cr.create_intermediate_table(
        membershipIdentifier=member_id,
        name=ctx.unique_name("sim2real_itdup_t").replace("-", "_"),
        populationAnalysisConfiguration={"sqlParameters": {"queryString": "SELECT two FROM source_rows"}},
        retentionInDays=1,
        tags={"sim2real": CHECK},
    )["intermediateTable"]["id"]
    ctx.on_cleanup(_teardown(
        lambda m=member_id, t=itable_id: cr.delete_intermediate_table(
            membershipIdentifier=m, intermediateTableIdentifier=t), *_MISSING))
    assert _UUID.match(itable_id), f"intermediate table id {itable_id!r} is not a UUID"

    ids = {"membershipIdentifier": member_id, "intermediateTableIdentifier": itable_id}
    kept = {"v1": {"custom": {"allowedAnalyses": ["ANY_QUERY"], "allowedAnalysisProviders": [me]}}}
    other = {"v1": {"custom": {"allowedAnalyses": ["ANY_QUERY"], "allowedAnalysisProviders": [me],
                               "additionalAnalyses": "NOT_ALLOWED"}}}

    accepted = cr.create_intermediate_table_analysis_rule(
        **ids, analysisRuleType="CUSTOM", analysisRulePolicy=kept)["analysisRule"]
    ctx.on_cleanup(_teardown(
        lambda: cr.delete_intermediate_table_analysis_rule(**ids, analysisRuleType="CUSTOM"), *_MISSING))
    assert accepted["analysisRulePolicy"] == kept, f"first rule echoed {accepted['analysisRulePolicy']!r}"

    code, status, msg = _refused(lambda: cr.create_intermediate_table_analysis_rule(
        **ids, analysisRuleType="CUSTOM", analysisRulePolicy=other))
    assert (code, status) == ("ValidationException", 400), f"a second CUSTOM rule drew {(code, status)!r}"
    assert msg.startswith("For the membership: ") and msg.endswith(
        " already has a Custom analysis rule."), f"a second CUSTOM rule drew message {msg!r}"

    stored = _rule_policy(cr, ids, kept, budget)
    assert stored == kept, f"after the refused create the stored policy is {stored!r}, expected {kept!r}"
    table = cr.get_intermediate_table(**ids)["intermediateTable"]
    assert table.get("analysisRuleTypes") == ["CUSTOM"], (
        f"table lists rule types {table.get('analysisRuleTypes')!r}, expected exactly one CUSTOM"
    )

    cr.delete_intermediate_table_analysis_rule(**ids, analysisRuleType="CUSTOM")
    retried = cr.create_intermediate_table_analysis_rule(
        **ids, analysisRuleType="CUSTOM", analysisRulePolicy=other)["analysisRule"]
    assert retried["analysisRulePolicy"] == other, (
        f"the same create after the delete echoed {retried['analysisRulePolicy']!r}"
    )
    stored = _rule_policy(cr, ids, other, budget)
    assert stored == other, f"after the accepted create the stored policy is {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

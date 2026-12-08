"""create-intermediate-table-duplicate-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-intermediate-table-duplicate-name-rejected"
GROUP = "control-plane"
SERVICES = ["cleanrooms"]

_QUERY = {"sqlParameters": {"queryString": "SELECT visit_day FROM daily_visits"}}


def _ignore_missing(undo):
    """A cleanup running ``undo()`` that returns only when the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _names(cr, membership_id: str) -> list[str]:
    names, token = [], None
    while True:
        kw = {"nextToken": token} if token else {}
        page = cr.list_intermediate_tables(membershipIdentifier=membership_id, **kw)
        names.extend(s["name"] for s in page["intermediateTableSummaries"])
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An intermediate table name is unique in its collaboration: a second create under a taken
    name is refused and adds nothing, while the same request under a fresh name succeeds.
    """
    cr = ctx.client("cleanrooms")
    suffix = ctx.unique_name("x").split("x", 1)[1].lower().replace("-", "")[:10]
    label = {"sim2real": CHECK}

    collab_id = cr.create_collaboration(
        name=f"sim2real-cr-dup-{suffix}", description="single-member collaboration",
        members=[], creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="owner", queryLogStatus="DISABLED", tags=label,
    )["collaboration"]["id"]
    ctx.on_cleanup(_ignore_missing(lambda: cr.delete_collaboration(collaborationIdentifier=collab_id)))
    membership_id = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags=label,
    )["membership"]["id"]

    taken = f"visits_{suffix}"
    first = cr.create_intermediate_table(
        membershipIdentifier=membership_id, name=taken,
        populationAnalysisConfiguration=_QUERY, tags=label,
    )["intermediateTable"]
    ctx.on_cleanup(_ignore_missing(lambda i=first["id"]: cr.delete_intermediate_table(
        membershipIdentifier=membership_id, intermediateTableIdentifier=i)))
    assert first["name"] == taken, f"the first table was named {first['name']!r}"

    code, message = _refusal(lambda: cr.create_intermediate_table(
        membershipIdentifier=membership_id, name=taken,
        populationAnalysisConfiguration=_QUERY, tags=label,
    ))
    assert code == "ConflictException", f"a create under a taken name answered {code!r}: {message!r}"
    # The message names the refused item and the membership between this fixed wording.
    assert message.startswith("The IntermediateTableItem ") and message.endswith(
        " already exists."), f"a create under a taken name was refused with {message!r}"
    assert _names(cr, membership_id) == [taken], (
        f"after the refusal the membership lists {_names(cr, membership_id)!r}")

    fresh = f"visits_b_{suffix}"
    second = cr.create_intermediate_table(
        membershipIdentifier=membership_id, name=fresh,
        populationAnalysisConfiguration=_QUERY, tags=label,
    )["intermediateTable"]
    ctx.on_cleanup(_ignore_missing(lambda i=second["id"]: cr.delete_intermediate_table(
        membershipIdentifier=membership_id, intermediateTableIdentifier=i)))
    assert second["status"] == "CREATED", f"the fresh-name table was {second['status']!r}"
    assert sorted(_names(cr, membership_id)) == sorted([taken, fresh]), (
        f"the membership lists {_names(cr, membership_id)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

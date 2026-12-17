"""update-glossary-term-applies-a-replayed-client-token-again."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-glossary-term-applies-a-replayed-client-token-again"
GROUP = "glossary"
SERVICES = ["glue"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stored(glue, term: str) -> tuple[str, str]:
    got = glue.get_glossary_term(Identifier=term)
    return got["Name"], got["ShortDescription"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateGlossaryTerm runs again on every request that repeats a ClientToken: a replay after a
    newer update restores the replayed values, and the token reused with new values applies them.
    """
    glue = ctx.client("glue")
    glossary = glue.create_glossary(
        Name=ctx.unique_name("sim2real-gterm-"), Description="sim2real glossary"
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary(Identifier=glossary), "EntityNotFoundException"))
    term = glue.create_glossary_term(
        GlossaryIdentifier=glossary, Name="net_revenue", ShortDescription="draft"
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary_term(Identifier=term), "EntityNotFoundException"))

    token = ctx.unique_name("sim2real-gterm-token-")
    first = glue.update_glossary_term(Identifier=term, ShortDescription="reviewed", ClientToken=token)
    assert (first["Id"], first["GlossaryId"], first["ShortDescription"]) == (term, glossary, "reviewed"), (
        f"the first update answered {first!r}"
    )
    assert _stored(glue, term) == ("net_revenue", "reviewed"), f"after the first update: {_stored(glue, term)!r}"

    replay = glue.update_glossary_term(Identifier=term, ShortDescription="reviewed", ClientToken=token)
    same = {k: replay[k] for k in ("Id", "GlossaryId", "Name", "ShortDescription")}
    assert same == {k: first[k] for k in same}, f"an identical replay answered {same!r}, first {first!r}"

    other = ctx.unique_name("sim2real-gterm-token-")
    glue.update_glossary_term(Identifier=term, ShortDescription="approved", ClientToken=other)
    assert _stored(glue, term) == ("net_revenue", "approved"), f"after a newer update: {_stored(glue, term)!r}"

    again = glue.update_glossary_term(Identifier=term, ShortDescription="reviewed", ClientToken=token)
    assert again["ShortDescription"] == "reviewed", f"the late replay answered {again!r}"
    assert _stored(glue, term) == ("net_revenue", "reviewed"), (
        f"a late replay of the first token left the term at {_stored(glue, term)!r}"
    )

    reused = glue.update_glossary_term(Identifier=term, ShortDescription="retired", ClientToken=token)
    assert reused["ShortDescription"] == "retired", f"the token reused with new values answered {reused!r}"
    assert _stored(glue, term) == ("net_revenue", "retired"), (
        f"the token reused with new values left the term at {_stored(glue, term)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""update-glossary-reused-client-token-applies-each-request."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-glossary-reused-client-token-applies-each-request"
GROUP = "business-context"
SERVICES = ["glue"]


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


def _settles_to(glue, glossary_id: str, name: str, description: str, budget_s: float = 30.0) -> dict:
    """GetGlossary re-read until it shows ``name`` and ``description``; raise after ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        got = glue.get_glossary(Identifier=glossary_id)
        if got.get("Name") == name and got.get("Description") == description:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GetGlossary never showed description {description!r} within {budget_s:.0f}s; "
                f"last read name {got.get('Name')!r}, description {got.get('Description')!r}"
            )
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateGlossary applies every request it accepts: a retry with the same ClientToken keeps the
    update, and reusing that token after another update, or with new values, applies those values.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-catalog-aws-glue-api-semantics.html
    """
    glue = ctx.client("glue")
    name = ctx.unique_name("sim2real-gloss-token-")
    created = glue.create_glossary(Name=name, Description="Finance terms, draft")
    glossary_id = created["Id"]
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary(Identifier=glossary_id), "EntityNotFoundException"))

    token = str(uuid.uuid4())
    first = "Finance terms, reviewed"
    answer = glue.update_glossary(Identifier=glossary_id, Description=first, ClientToken=token)
    assert answer["Description"] == first, f"UpdateGlossary answered description {answer.get('Description')!r}"
    _settles_to(glue, glossary_id, name, first)

    retry = glue.update_glossary(Identifier=glossary_id, Description=first, ClientToken=token)
    assert (retry["Id"], retry["Name"], retry["Description"]) == (glossary_id, name, first), (
        f"a retry with the same token answered {retry!r}, expected the first update's values"
    )
    _settles_to(glue, glossary_id, name, first)

    second = "Finance terms, approved"
    glue.update_glossary(Identifier=glossary_id, Description=second, ClientToken=str(uuid.uuid4()))
    _settles_to(glue, glossary_id, name, second)

    replay = glue.update_glossary(Identifier=glossary_id, Description=first, ClientToken=token)
    assert replay["Description"] == first, (
        f"replaying the first token after another update answered description {replay.get('Description')!r}"
    )
    _settles_to(glue, glossary_id, name, first)

    changed = "Finance terms, archived"
    reused = glue.update_glossary(Identifier=glossary_id, Description=changed, ClientToken=token)
    assert reused["Description"] == changed, (
        f"the reused token with a new description answered {reused.get('Description')!r}, expected {changed!r}"
    )
    final = _settles_to(glue, glossary_id, name, changed)
    assert final["Id"] == glossary_id, f"GetGlossary returned Id {final.get('Id')!r} for the updated glossary"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

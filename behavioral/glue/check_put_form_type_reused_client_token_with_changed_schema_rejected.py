"""put-form-type-reused-client-token-with-changed-schema-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-form-type-reused-client-token-with-changed-schema-rejected"
GROUP = "idempotency"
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected PutFormType to be refused, it returned {result!r}")


def _form_name(ctx) -> str:
    """A form type name: an uppercase letter, then word characters only."""
    raw = ctx.unique_name("sim2real-fttok-")
    return "Tok" + "".join(ch for ch in raw if ch.isalnum())


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Reusing a PutFormType ClientToken with a different schema is refused and the stored
    schema stays the first one; the same change under a fresh token is applied.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_PutFormType.html
    """
    glue = ctx.client("glue")
    name = _form_name(ctx)
    token = str(uuid.uuid4())
    schema = f"structure {name} {{\n    owner: String\n}}"
    changed = f"structure {name} {{\n    owner: String\n    retention: Integer\n}}"

    created = glue.put_form_type(Name=name, Schema=schema, ClientToken=token)
    form_id = created["Id"]
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_form_type(Identifier=form_id), "EntityNotFoundException")
    )
    before = glue.get_form_type(Identifier=form_id)
    assert before["Schema"] == schema, f"GetFormType holds {before['Schema']!r}, expected {schema!r}"

    got = _refusal(lambda: glue.put_form_type(Name=name, Schema=changed, ClientToken=token))
    assert got == ("ConcurrentModificationException", "Not fully identical request"), (
        f"reusing the token with a changed schema answered {got!r}"
    )

    held = glue.get_form_type(Identifier=form_id)
    assert held["Schema"] == schema, (
        f"the refused PutFormType changed Schema to {held['Schema']!r}; expected {schema!r}"
    )
    assert held["UpdatedAt"] == before["UpdatedAt"], (
        f"the refused PutFormType moved UpdatedAt from {before['UpdatedAt']!r} "
        f"to {held['UpdatedAt']!r}"
    )

    # Legal neighbour: the identical change under a fresh token is applied.
    glue.put_form_type(Name=name, Schema=changed, ClientToken=str(uuid.uuid4()))
    applied = glue.get_form_type(Identifier=form_id)
    assert applied["Schema"] == changed, (
        f"the change under a fresh token left Schema={applied['Schema']!r}, expected {changed!r}"
    )
    assert applied["UpdatedAt"] > before["UpdatedAt"], (
        f"the change under a fresh token left UpdatedAt at {applied['UpdatedAt']!r}, "
        f"expected a time later than {before['UpdatedAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

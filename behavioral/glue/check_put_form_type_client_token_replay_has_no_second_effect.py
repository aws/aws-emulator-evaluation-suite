"""put-form-type-client-token-replay-has-no-second-effect."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-form-type-client-token-replay-has-no-second-effect"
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


def _form_name(ctx) -> str:
    """A form type name: an uppercase letter, then word characters only."""
    raw = ctx.unique_name("sim2real-ftidem-")
    return "Idem" + "".join(ch for ch in raw if ch.isalnum())


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A PutFormType replayed with its ClientToken and identical input returns the first result
    and leaves the stored form type untouched; a write under a new token does take effect.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_PutFormType.html
    """
    glue = ctx.client("glue")
    name = _form_name(ctx)
    token = str(uuid.uuid4())
    schema = f"structure {name} {{\n    steward: String\n    tier: Integer\n}}"

    first = glue.put_form_type(Name=name, Schema=schema, ClientToken=token)
    form_id = first["Id"]
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_form_type(Identifier=form_id), "EntityNotFoundException")
    )
    assert (first["Id"], first["Name"], first["Schema"]) == (name, name, schema), (
        f"first PutFormType answered Id={first['Id']!r} Name={first['Name']!r} "
        f"Schema={first['Schema']!r}; expected the name and the schema it was given"
    )
    stored = glue.get_form_type(Identifier=form_id)
    stamp = stored["UpdatedAt"]

    replay = glue.put_form_type(Name=name, Schema=schema, ClientToken=token)
    replay_view = {k: replay[k] for k in ("Id", "Name", "Schema")}
    first_view = {k: first[k] for k in ("Id", "Name", "Schema")}
    assert replay_view == first_view, (
        f"the replayed PutFormType answered {replay_view!r}, not the first result {first_view!r}"
    )
    after_replay = glue.get_form_type(Identifier=form_id)
    assert after_replay["Schema"] == schema, (
        f"after the replay GetFormType holds Schema={after_replay['Schema']!r}, expected {schema!r}"
    )
    assert after_replay["UpdatedAt"] == stamp, (
        f"the replay moved UpdatedAt from {stamp!r} to {after_replay['UpdatedAt']!r}; "
        "a replayed token must have no second effect"
    )

    # Positive control: a new token with a changed schema is a new write.
    changed = f"structure {name} {{\n    steward: String\n    tier: Integer\n    region: String\n}}"
    glue.put_form_type(Name=name, Schema=changed, ClientToken=str(uuid.uuid4()))
    after_write = glue.get_form_type(Identifier=form_id)
    assert after_write["Schema"] == changed, (
        f"a PutFormType under a new token left Schema={after_write['Schema']!r}, "
        f"expected the changed schema {changed!r}"
    )
    assert after_write["UpdatedAt"] > stamp, (
        f"a write under a new token left UpdatedAt at {after_write['UpdatedAt']!r}, "
        f"expected a time later than {stamp!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

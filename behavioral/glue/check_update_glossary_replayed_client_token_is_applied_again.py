"""update-glossary-replayed-client-token-is-applied-again."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-glossary-replayed-client-token-is-applied-again"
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


def _view(resp: dict) -> tuple:
    return resp["Id"], resp["Name"], resp.get("Description")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateGlossary replayed with one client token and identical parameters answers as the first call
    did and is applied again: replayed after a newer update, it restores the description it carries.
    """
    glue = ctx.client("glue")
    original = ctx.unique_name("sim2real-glue-idem-")
    renamed = ctx.unique_name("sim2real-glue-idem-renamed-")

    created = glue.create_glossary(
        Name=original, Description="Revenue reporting terms", ClientToken=str(uuid.uuid4())
    )
    glossary_id = created["Id"]
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_glossary(Identifier=glossary_id), "EntityNotFoundException"
    ))
    assert re.fullmatch(r"[a-z0-9]{1,36}", glossary_id), (
        f"CreateGlossary Id is {len(glossary_id)} characters, not 1-36 lowercase letters and digits"
    )
    assert created["Name"] == original, f"CreateGlossary answered Name {created['Name']!r}, expected {original!r}"

    token = str(uuid.uuid4())
    request = {
        "Identifier": glossary_id,
        "Name": renamed,
        "Description": "Revenue and refund reporting terms",
        "ClientToken": token,
    }
    first = glue.update_glossary(**request)
    assert _view(first) == (glossary_id, renamed, "Revenue and refund reporting terms"), (
        f"the first update answered {_view(first)[1:]!r}"
    )
    after_first = glue.get_glossary(Identifier=glossary_id)
    assert (after_first["Name"], after_first["Description"]) == (renamed, request["Description"]), (
        f"GetGlossary after the update shows {after_first['Name']!r} / {after_first['Description']!r}"
    )
    assert after_first["UpdatedAt"] >= after_first["CreatedAt"], (
        f"UpdatedAt {after_first['UpdatedAt']!r} precedes CreatedAt {after_first['CreatedAt']!r}"
    )

    replay = glue.update_glossary(**request)
    assert _view(replay) == _view(first), (
        f"the replayed update answered {_view(replay)[1:]!r}, the first answered {_view(first)[1:]!r}"
    )
    after_replay = glue.get_glossary(Identifier=glossary_id)
    assert (after_replay["Name"], after_replay["Description"]) == (renamed, request["Description"]), (
        f"GetGlossary after the replay shows {after_replay['Name']!r} / {after_replay['Description']!r}"
    )

    fresh = glue.update_glossary(
        Identifier=glossary_id, Name=renamed, Description="Refund reporting terms",
        ClientToken=str(uuid.uuid4()),
    )
    assert fresh["Description"] == "Refund reporting terms", (
        f"an update under a new token answered {fresh['Description']!r}"
    )
    newer = glue.get_glossary(Identifier=glossary_id)
    assert newer["Description"] == "Refund reporting terms", (
        f"GetGlossary after the newer update shows {newer['Description']!r}"
    )
    late = glue.update_glossary(**request)
    after_late = glue.get_glossary(Identifier=glossary_id)
    assert (_view(late), after_late["Description"]) == (_view(first), "Revenue and refund reporting terms"), (
        f"replaying the first token after a newer update answered {_view(late)[1:]!r} and left "
        f"Description {after_late['Description']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

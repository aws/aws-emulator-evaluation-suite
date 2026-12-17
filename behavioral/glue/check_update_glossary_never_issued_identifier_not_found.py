"""update-glossary-never-issued-identifier-not-found."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-glossary-never-issued-identifier-not-found"
GROUP = "not-found"
SERVICES = ["glue"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _named(glue, name: str) -> list[str]:
    found: list[str] = []
    kwargs: dict = {}
    for _ in range(20):
        resp = glue.list_glossaries(**kwargs)
        found += [g["Id"] for g in resp.get("Items", []) if g.get("Name") == name]
        if not resp.get("NextToken"):
            return found
        kwargs["NextToken"] = resp["NextToken"]
    raise AssertionError("ListGlossaries still returned a NextToken after 20 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateGlossary on a well-formed identifier no glossary was ever issued answers
    EntityNotFoundException and creates nothing, while the same update on a real glossary applies.
    """
    glue = ctx.client("glue")
    glossary = glue.create_glossary(Name=ctx.unique_name("sim2real-glupd-"), Description="before")
    glossary_id = glossary["Id"]
    assert re.fullmatch(r"[a-z0-9]{1,36}", glossary_id), f"CreateGlossary returned a malformed Id {glossary_id!r}"
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary(Identifier=glossary_id), "EntityNotFoundException"))

    # Issued ids are shorter than the 36-character maximum, so padding one yields an id never issued.
    never = glossary_id.ljust(36, "0")
    assert never != glossary_id and len(never) == 36, f"padded id has {len(never)} characters"
    target_name = ctx.unique_name("sim2real-glupd-renamed-")

    for op, call in (
        ("UpdateGlossary", lambda: glue.update_glossary(Identifier=never, Name=target_name, Description="after")),
        ("GetGlossary", lambda: glue.get_glossary(Identifier=never)),
    ):
        code, message = _refusal(call)
        assert code == "EntityNotFoundException", f"{op} on a never-issued id answered {code!r}: {message!r}"
        assert message.startswith("Business glossary ") and message.endswith(" not found."), (
            f"{op} on a never-issued id answered the message {message!r}"
        )
    assert _named(glue, target_name) == [], "the refused update left a glossary holding the requested name"
    untouched = glue.get_glossary(Identifier=glossary_id)
    assert untouched["Description"] == "before", (
        f"the real glossary's Description became {untouched.get('Description')!r} after the refused update"
    )

    updated = glue.update_glossary(Identifier=glossary_id, Name=target_name, Description="after")
    assert updated["Id"] == glossary_id, "UpdateGlossary on the real glossary returned another Id"
    after = glue.get_glossary(Identifier=glossary_id)
    assert (after["Name"], after["Description"]) == (target_name, "after"), (
        f"the real glossary reads {after['Name']!r}/{after.get('Description')!r}, expected the update"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""create-glossary-description-limit-counts-characters-not-bytes."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-glossary-description-limit-counts-characters-not-bytes"
GROUP = "validation"
SERVICES = ["glue"]

_LIMIT = 2048


def _drop(undo):
    """A cleanup where only EntityNotFoundException means the glossary is already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    return go


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A glossary Description of 2048 two-byte UTF-8 characters, 4096 bytes in all, is accepted
    and read back unchanged: the 2048 bound counts characters, not bytes.
    """
    glue = ctx.client("glue")

    wide = ("é" * (_LIMIT - 1)) + "ñ"
    assert len(wide) == _LIMIT and len(wide.encode("utf-8")) == 2 * _LIMIT

    name = ctx.unique_name("sim2real-gloss-wide-")
    made = glue.create_glossary(Name=name, Description=wide)
    gid = made["Id"]
    assert re.fullmatch(r"[a-z0-9]{1,36}", gid), f"CreateGlossary returned Id {gid!r}"
    ctx.on_cleanup(_drop(lambda g=gid: glue.delete_glossary(Identifier=g)))

    stored = glue.get_glossary(Identifier=gid).get("Description", "")
    assert stored == wide, (
        f"the Description read back as {len(stored)} characters "
        f"({len(stored.encode('utf-8'))} bytes) ending {stored[-2:]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

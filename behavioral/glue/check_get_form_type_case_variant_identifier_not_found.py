"""get-form-type-case-variant-identifier-not-found."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-form-type-case-variant-identifier-not-found"
GROUP = "business-context"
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


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` fails with; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to fail but returned {out!r}")


def _listed_until(ctx, glue, name: str) -> list[str]:
    """Every form type id ListFormTypes pages through, re-read until ``name`` is among them."""
    deadline = time.monotonic() + max(20.0, min(60.0, (ctx.time_left() or 60.0) - 30.0))
    while True:
        ids, token = [], None
        while True:
            page = glue.list_form_types(**({"NextToken": token} if token else {}))
            ids += [item["Id"] for item in page["Items"]]
            token = page.get("NextToken")
            if not token:
                break
        if name in ids or time.monotonic() > deadline:
            return ids
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Form type identifiers are case-sensitive: GetFormType on a name differing from a live form
    type only in letter case is not found, while the exact name reads back its schema.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_GetFormType.html
    """
    glue = ctx.client("glue")
    tail = uuid.uuid4().hex[:12]
    name = f"Sim2realCase{tail}"
    variant = f"SIM2REALCASE{tail.upper()}"
    schema = f"structure {name} {{ region: String }}"

    glue.put_form_type(Name=name, Schema=schema)
    ctx.on_cleanup(_teardown(lambda: glue.delete_form_type(Identifier=name), "EntityNotFoundException"))

    read = glue.get_form_type(Identifier=name)
    assert (read["Id"], read["Schema"]) == (name, schema), (
        f"GetFormType on the exact name returned {(read.get('Id'), read.get('Schema'))!r}"
    )

    code, message = _refused(lambda: glue.get_form_type(Identifier=variant))
    assert code == "EntityNotFoundException", f"GetFormType on the upper-cased name answered {code!r}"
    # The message names the identifier as sent, in its own letter case.
    assert message.startswith("Metadata form type ") and message.endswith(" not found."), (
        f"GetFormType's not-found message reads {message!r}"
    )
    assert variant in message and name not in message, (
        f"GetFormType's not-found message {message!r} does not name the upper-cased identifier"
    )

    again = glue.get_form_type(Identifier=name)
    assert again["Schema"] == schema, f"the exact name's schema became {again.get('Schema')!r}"
    listed = _listed_until(ctx, glue, name)
    assert name in listed, f"ListFormTypes does not list {name!r}"
    assert variant not in listed, f"ListFormTypes lists the case variant {variant!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

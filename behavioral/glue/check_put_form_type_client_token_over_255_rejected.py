"""put-form-type-client-token-over-255-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-form-type-client-token-over-255-rejected"
GROUP = "business-context"
SERVICES = ["glue"]

_TOKEN_MAX = 255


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutFormType refuses a 256-character ClientToken without creating the form type, and the
    same request with a 255-character token creates it.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_PutFormType.html
    """
    glue = ctx.client("glue")
    name = f"Sim2realTok{uuid.uuid4().hex[:12]}"
    schema = f"structure {name} {{ owner: String }}"
    ctx.on_cleanup(_teardown(lambda: glue.delete_form_type(Identifier=name), "EntityNotFoundException"))

    token_seed = uuid.uuid4().hex
    over = (token_seed * 8)[: _TOKEN_MAX + 1]
    at_limit = (token_seed * 8)[:_TOKEN_MAX]

    got = _refused(lambda: glue.put_form_type(Name=name, Schema=schema, ClientToken=over))
    expected = (
        "InvalidInputException",
        "1 validation error detected: Value at 'clientToken' failed to satisfy constraint: "
        "Member must have length less than or equal to 255",
    )
    assert got == expected, f"PutFormType with a 256-character ClientToken answered {got!r}"

    absent, _ = _refused(lambda: glue.get_form_type(Identifier=name))
    assert absent == "EntityNotFoundException", f"after the refused put, GetFormType answered {absent!r}"

    made = glue.put_form_type(Name=name, Schema=schema, ClientToken=at_limit)
    assert made["Id"] == name, f"PutFormType with a 255-character token returned Id {made.get('Id')!r}"
    read = glue.get_form_type(Identifier=name)
    assert (read["Name"], read["Schema"]) == (name, schema), (
        f"GetFormType after the accepted put returned {(read.get('Name'), read.get('Schema'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

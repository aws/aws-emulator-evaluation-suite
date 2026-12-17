"""put-form-type-name-over-128-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-form-type-name-over-128-chars-rejected"
GROUP = "validation"
SERVICES = ["glue"]

_MAX_NAME = 128


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _sized_name(seed: str, size: int) -> str:
    """An uppercase-led word name of exactly ``size`` characters built from ``seed``."""
    core = "F" + "".join(ch for ch in seed if ch.isalnum())
    return (core + "q" * size)[:size]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutFormType accepts a Name of exactly 128 characters and refuses one of 129 with
    InvalidInputException, leaving no form type behind under the longer name.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/catalog-metadata-forms.html
    """
    glue = ctx.client("glue")
    seed = ctx.unique_name("sim2real-ftlen-")

    at_limit = _sized_name(seed, _MAX_NAME)
    over_limit = at_limit + "z"
    assert len(at_limit) == _MAX_NAME and len(over_limit) == _MAX_NAME + 1, (
        f"built names of {len(at_limit)} and {len(over_limit)} characters"
    )

    # Positive control: the legal neighbour at the bound is stored and readable.
    made = glue.put_form_type(Name=at_limit, Schema=f"structure {at_limit} {{ owner: String }}")
    ctx.on_cleanup(
        _teardown(lambda n=at_limit: glue.delete_form_type(Identifier=n), "EntityNotFoundException")
    )
    assert made["Name"] == at_limit, f"PutFormType echoed a Name of {len(made['Name'])} chars"
    assert made["Id"] == at_limit, f"PutFormType returned an Id of {len(made['Id'])} chars, expected the name"
    read = glue.get_form_type(Identifier=made["Id"])
    assert read["Name"] == at_limit, (
        f"GetFormType returned a Name of {len(read['Name'])} chars, expected the 128-char name"
    )

    # One character past the bound is refused.
    code, message = _refusal(
        lambda: glue.put_form_type(Name=over_limit, Schema=f"structure {over_limit} {{ owner: String }}")
    )
    assert code == "InvalidInputException", f"a 129-char Name was refused with {code!r}: {message!r}"
    expected = (
        "1 validation error detected: Value at 'name' failed to satisfy constraint: "
        "Member must have length less than or equal to 128"
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    # The refused name never became a form type.
    code, message = _refusal(lambda: glue.get_form_type(Identifier=over_limit))
    assert code == "EntityNotFoundException", (
        f"reading the refused 129-char name gave {code!r}: {message!r}"
    )
    expected = f"Metadata form type {over_limit} not found."
    assert message == expected, f"not-found message was {message!r}, expected {expected!r}"

    # The stored neighbour is unaffected by the refusal.
    again = glue.get_form_type(Identifier=at_limit)
    assert again["Schema"] == f"structure {at_limit} {{ owner: String }}", (
        f"the 128-char form type's Schema changed to {again['Schema']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

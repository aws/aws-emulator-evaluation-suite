"""put-form-type-schema-over-100000-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-form-type-schema-over-100000-chars-rejected"
GROUP = "validation"
SERVICES = ["glue"]

_MAX_SCHEMA = 100000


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


def _padded_schema(name: str, size: int) -> str:
    """A one-member Smithy structure for ``name``, blank-padded to exactly ``size`` ASCII bytes."""
    head = f"structure {name} {{\n    label: String\n"
    tail = "}"
    return head + " " * (size - len(head) - len(tail)) + tail


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutFormType stores a Schema of exactly 100000 bytes and refuses one of 100001 with
    InvalidInputException, so the refused write leaves no form type under its name.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_PutFormType.html
    """
    glue = ctx.client("glue")
    seed = "".join(ch for ch in ctx.unique_name("sim2real-ftschema-") if ch.isalnum())
    kept_name = "Kept" + seed
    refused_name = "Refused" + seed

    at_limit = _padded_schema(kept_name, _MAX_SCHEMA)
    over_limit = _padded_schema(refused_name, _MAX_SCHEMA + 1)
    assert len(at_limit.encode()) == _MAX_SCHEMA, f"built a {len(at_limit.encode())}-byte schema"
    assert len(over_limit.encode()) == _MAX_SCHEMA + 1, f"built a {len(over_limit.encode())}-byte schema"

    # Positive control: the schema at the bound is accepted and read back whole.
    made = glue.put_form_type(Name=kept_name, Schema=at_limit)
    ctx.on_cleanup(
        _teardown(lambda n=kept_name: glue.delete_form_type(Identifier=n), "EntityNotFoundException")
    )
    assert made["Id"] == kept_name, f"PutFormType returned Id {made['Id']!r}, expected {kept_name!r}"
    stored = glue.get_form_type(Identifier=kept_name)["Schema"]
    assert stored == at_limit, (
        f"GetFormType returned a {len(stored)}-char Schema, expected the {_MAX_SCHEMA}-byte one stored"
    )

    # One byte past the bound is refused.
    code, message = _refusal(lambda: glue.put_form_type(Name=refused_name, Schema=over_limit))
    assert code == "InvalidInputException", f"a 100001-byte Schema was refused with {code!r}: {message!r}"
    expected = (
        "1 validation error detected: Value at 'schema' failed to satisfy constraint: "
        "Member must have length less than or equal to 100000"
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    # Nothing was created under the refused name.
    code, message = _refusal(lambda: glue.get_form_type(Identifier=refused_name))
    assert code == "EntityNotFoundException", f"reading the refused form type gave {code!r}: {message!r}"
    expected = f"Metadata form type {refused_name} not found."
    assert message == expected, f"not-found message was {message!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

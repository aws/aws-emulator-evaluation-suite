"""put-form-type-client-token-with-newline-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-form-type-client-token-with-newline-rejected"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutFormType's ClientToken is single-line: a token holding a line feed is refused and no form
    type appears, while the same token with a tab, which the pattern allows, is accepted.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_PutFormType.html
    """
    glue = ctx.client("glue")
    name = f"Sim2realLine{uuid.uuid4().hex[:12]}"
    schema = f"structure {name} {{ steward: String }}"
    ctx.on_cleanup(_teardown(lambda: glue.delete_form_type(Identifier=name), "EntityNotFoundException"))

    left, right = uuid.uuid4().hex[:16], uuid.uuid4().hex[:16]
    got = _refused(lambda: glue.put_form_type(Name=name, Schema=schema, ClientToken=f"{left}\n{right}"))
    pattern = "[\\u0020-\\uD7FF\\uE000-\\uFFFD\\uD800\\uDC00-\\uDBFF\\uDFFF\\t]*"
    expected = (
        "InvalidInputException",
        "1 validation error detected: Value at 'clientToken' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {pattern}",
    )
    assert got == expected, f"PutFormType with a line feed in ClientToken answered {got!r}"

    absent, _ = _refused(lambda: glue.get_form_type(Identifier=name))
    assert absent == "EntityNotFoundException", f"after the refused put, GetFormType answered {absent!r}"

    made = glue.put_form_type(Name=name, Schema=schema, ClientToken=f"{left}\t{right}")
    assert made["Id"] == name, f"PutFormType with a tab in ClientToken returned Id {made.get('Id')!r}"
    read = glue.get_form_type(Identifier=name)
    assert (read["Name"], read["Schema"]) == (name, schema), (
        f"GetFormType after the accepted put returned {(read.get('Name'), read.get('Schema'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

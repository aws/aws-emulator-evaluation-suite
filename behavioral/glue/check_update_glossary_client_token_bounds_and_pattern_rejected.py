"""update-glossary-client-token-bounds-and-pattern-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-glossary-client-token-bounds-and-pattern-rejected"
GROUP = "validation"
SERVICES = ["glue"]

_TOKEN_PATTERN = "[\\u0020-\\uD7FF\\uE000-\\uFFFD\\uD800\\uDC00-\\uDBFF\\uDFFF\\t]*"


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateGlossary refuses a ClientToken of 256 characters, of none or holding a newline and
    leaves the glossary unrenamed; 255 characters and a tab are accepted and rename it.
    """
    glue = ctx.client("glue")
    unchecked = ctx.client("glue", config=Config(parameter_validation=False))
    original = ctx.unique_name("sim2real-gloss-token-")
    glossary_id = glue.create_glossary(Name=original)["Id"]
    ctx.on_cleanup(_gone_ok(lambda: glue.delete_glossary(Identifier=glossary_id)))

    prefix = "1 validation error detected: Value at 'clientToken' failed to satisfy constraint: "

    def update(client, token):
        return client.update_glossary(
            Identifier=glossary_id, Name=original + "-refused", ClientToken=token
        )

    got = _refusal(lambda: update(glue, "k" * 256))
    too_long = prefix + "Member must have length less than or equal to 255"
    assert got == ("InvalidInputException", too_long), f"a 256-character ClientToken gave {got!r}"
    got = _refusal(lambda: update(unchecked, ""))
    too_short = prefix + "Member must have length greater than or equal to 1"
    assert got == ("InvalidInputException", too_short), f"an empty ClientToken gave {got!r}"
    got = _refusal(lambda: update(glue, "line\nbreak"))
    off_pattern = prefix + f"Member must satisfy regular expression pattern: {_TOKEN_PATTERN}"
    assert got == ("InvalidInputException", off_pattern), f"a ClientToken with a newline gave {got!r}"
    held = glue.get_glossary(Identifier=glossary_id)["Name"]
    assert held == original, f"after the refused updates GetGlossary names {held!r}, not {original!r}"

    for suffix, token in (("-max", "k" * 255), ("-tab", "tab\tseparated")):
        renamed = glue.update_glossary(Identifier=glossary_id, Name=original + suffix, ClientToken=token)
        assert renamed["Name"] == original + suffix, (
            f"UpdateGlossary with a {len(token)}-character token answered Name {renamed['Name']!r}"
        )
        held = glue.get_glossary(Identifier=glossary_id)["Name"]
        assert held == original + suffix, f"GetGlossary names {held!r}, expected {original + suffix!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

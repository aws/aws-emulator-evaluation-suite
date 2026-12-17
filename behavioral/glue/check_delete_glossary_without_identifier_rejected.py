"""delete-glossary-without-identifier-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-glossary-without-identifier-rejected"
GROUP = "business-context"
SERVICES = ["glue"]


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
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteGlossary sent without its required Identifier is refused by the service and deletes
    nothing; the same call naming the glossary then removes it.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-catalog-aws-glue-api-semantics.html
    """
    glue = ctx.client("glue")
    # The SDK would refuse the request locally; the service's own answer is the subject.
    raw = ctx.client("glue", config=Config(parameter_validation=False))

    name = ctx.unique_name("sim2real-gloss-del-")
    glossary_id = glue.create_glossary(Name=name, Description="kept until named")["Id"]
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary(Identifier=glossary_id), "EntityNotFoundException"))
    assert glue.get_glossary(Identifier=glossary_id)["Name"] == name, "the new glossary did not read back"

    got = _refusal(lambda: raw.delete_glossary())
    want = ("InvalidInputException", "identifier is required")
    assert got == want, f"DeleteGlossary without Identifier answered {got!r}, expected {want!r}"

    kept = glue.get_glossary(Identifier=glossary_id)
    assert (kept["Id"], kept["Name"]) == (glossary_id, name), (
        f"after the refused delete the glossary reads {kept.get('Name')!r}, expected it unchanged"
    )

    glue.delete_glossary(Identifier=glossary_id)
    got = _refusal(lambda: glue.get_glossary(Identifier=glossary_id))
    want = ("EntityNotFoundException", f"Business glossary {glossary_id} not found.")
    assert got == want, f"GetGlossary after the named delete answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

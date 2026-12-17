"""update-glossary-without-identifier-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-glossary-without-identifier-rejected"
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
    """UpdateGlossary sent without its required Identifier is refused and renames nothing; the
    same rename naming the glossary then takes effect on a later read.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-catalog-aws-glue-api-semantics.html
    """
    glue = ctx.client("glue")
    # The SDK would refuse the request locally; the service's own answer is the subject.
    raw = ctx.client("glue", config=Config(parameter_validation=False))

    original = ctx.unique_name("sim2real-gloss-upd-")
    renamed = f"{original}-renamed"
    glossary_id = glue.create_glossary(Name=original, Description="original wording")["Id"]
    ctx.on_cleanup(_teardown(lambda: glue.delete_glossary(Identifier=glossary_id), "EntityNotFoundException"))

    got = _refusal(lambda: raw.update_glossary(Name=renamed, Description="new wording"))
    want = ("InvalidInputException", "identifier is required")
    assert got == want, f"UpdateGlossary without Identifier answered {got!r}, expected {want!r}"

    kept = glue.get_glossary(Identifier=glossary_id)
    assert (kept["Name"], kept.get("Description")) == (original, "original wording"), (
        f"after the refused update the glossary reads {(kept['Name'], kept.get('Description'))!r}"
    )

    glue.update_glossary(Identifier=glossary_id, Name=renamed, Description="new wording")
    after = glue.get_glossary(Identifier=glossary_id)
    assert (after["Name"], after.get("Description")) == (renamed, "new wording"), (
        f"after the named update the glossary reads {(after['Name'], after.get('Description'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""batch-get-data-quality-result-control-character-id-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'batch-get-data-quality-result-control-character-id-rejected'
GROUP = 'validation'
SERVICES = ['glue']


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; a message AWS leaves out reads as ''."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A result id holding a control character is refused for the whole batch with no message,
    while the same id with a tab in its place is accepted and reported as not found.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_BatchGetDataQualityResult.html
    """
    glue = ctx.client("glue")
    stem = ctx.unique_name("dqresult-sim2real-")
    bad = f"{stem}\u0007"
    tabbed = f"{stem}\t"
    plain = f"{stem}b"

    control = glue.batch_get_data_quality_result(ResultIds=[tabbed, plain])
    assert control.get("Results", []) == [], f"ids never minted returned results: {control.get('Results')!r}"
    assert sorted(control.get("ResultsNotFound", [])) == sorted([tabbed, plain]), (
        f"ResultsNotFound was {control.get('ResultsNotFound')!r}, expected the tab id and the plain id"
    )

    alone = _refusal(lambda: glue.batch_get_data_quality_result(ResultIds=[bad]))
    assert alone == ("InvalidInputException", ""), (
        f"a lone control-character id gave {alone!r}, expected InvalidInputException with no message"
    )

    mixed = _refusal(lambda: glue.batch_get_data_quality_result(ResultIds=[plain, bad]))
    assert mixed == ("InvalidInputException", ""), (
        f"a batch holding one control-character id gave {mixed!r}, "
        "expected the whole batch refused as InvalidInputException with no message"
    )

    again = glue.batch_get_data_quality_result(ResultIds=[plain])
    assert again.get("ResultsNotFound") == [plain] and again.get("Results", []) == [], (
        f"the well-formed id alone answered {again!r}, expected it under ResultsNotFound only"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

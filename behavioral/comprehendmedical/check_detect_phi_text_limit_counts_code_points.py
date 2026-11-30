"""detect-phi-text-limit-counts-code-points."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detect-phi-text-limit-counts-code-points"
GROUP = "text-size"
SERVICES = ["comprehendmedical"]

_LIMIT = 20000
_ASTRAL = "\U0001F489"  # one code point, two UTF-16 units, four UTF-8 bytes


def _refusal(call):
    """Return (code, message) of the ClientError call raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"DetectPHI accepted {_LIMIT + 1} code points: {str(answer)[:300]}")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DetectPHI's 20000 text limit counts Unicode code points: 20000 astral characters (40000
    UTF-16 units, 80000 UTF-8 bytes) are analysed, and one more is refused.
    """
    cm = ctx.client("comprehendmedical")
    text = _ASTRAL * _LIMIT
    assert len(text.encode("utf-16-le")) // 2 == 2 * _LIMIT, "astral character is not a surrogate pair"

    accepted = cm.detect_phi(Text=text)
    assert accepted["ModelVersion"], f"no ModelVersion in the answer: {accepted!r}"

    got = _refusal(lambda: cm.detect_phi(Text=text + _ASTRAL))
    want = (
        "TextSizeLimitExceededException",
        "1 validation error detected: Value at 'text' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_LIMIT}",
    )
    assert got == want, f"{_LIMIT + 1} code points: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

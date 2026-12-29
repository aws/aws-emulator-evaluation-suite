"""describe-offerings-service-code-over-length-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'describe-offerings-service-code-over-length-rejected'
GROUP = 'validation'
SERVICES = ['savingsplans']

_MAX_LEN = 255


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An offering search takes a service code of up to 255 characters and matches no offering
    with an invented one at the bound; one character more is refused with the accepted services.
    """
    sp = ctx.client("savingsplans")
    at_bound = "Z" * _MAX_LEN
    over_bound = "Z" * (_MAX_LEN + 1)

    page = sp.describe_savings_plans_offerings(serviceCodes=[at_bound], maxResults=5)
    assert page["searchResults"] == [], (
        f"a {_MAX_LEN}-character invented service code matched offerings: {page['searchResults']!r}"
    )

    code, message = _refusal(
        lambda: sp.describe_savings_plans_offerings(serviceCodes=[over_bound], maxResults=5)
    )
    assert code == "ValidationException", (
        f"a {_MAX_LEN + 1}-character service code was refused with {code!r}"
    )
    head = (
        f"1 validation error detected: Value '[{over_bound}]' at 'baseRequest.serviceCodes' "
        "failed to satisfy constraint: Member must satisfy enum value set: ["
    )
    assert message.startswith(head) and message.endswith("]"), f"refusal text was {message!r}"
    listed = [part.strip() for part in message[len(head):-1].split(",")]
    assert len(listed) == len(set(listed)), f"the refusal names a service twice: {listed!r}"
    assert "AWSLambda" in listed, f"the refusal omits the accepted service AWSLambda: {listed!r}"
    assert over_bound not in listed, "the refusal lists the refused over-long code as accepted"
    assert message == head + ", ".join(listed) + "]", f"refusal text was {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

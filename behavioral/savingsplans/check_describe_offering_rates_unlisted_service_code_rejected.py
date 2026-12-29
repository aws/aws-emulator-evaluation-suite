"""describe-offering-rates-unlisted-service-code-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'describe-offering-rates-unlisted-service-code-rejected'
GROUP = 'validation'
SERVICES = ['savingsplans']

def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _listed_values(message: str, head: str) -> list[str]:
    """The comma-separated names inside the bracket that closes ``message`` after ``head``."""
    assert message.startswith(head) and message.endswith("]"), (
        f"refusal text {message!r} does not open with {head!r} and close a bracketed list"
    )
    return [part.strip() for part in message[len(head):-1].split(",")]


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An offering-rate search filtered to a listed service returns only that service's rates,
    and one filtered to a service outside the list is refused, naming the services it accepts in a bracketed list.
    """
    sp = ctx.client("savingsplans")

    page = sp.describe_savings_plans_offering_rates(serviceCodes=["AWSLambda"], maxResults=5)
    services = [row.get("serviceCode") for row in page["searchResults"]]
    assert services, f"a search filtered to AWSLambda returned no rates: {page!r}"
    assert set(services) == {"AWSLambda"}, (
        f"a search filtered to AWSLambda returned rates for {sorted(set(services))!r}"
    )

    code, message = _refusal(
        lambda: sp.describe_savings_plans_offering_rates(serviceCodes=["AmazonS3"], maxResults=5)
    )
    assert code == "ValidationException", f"an unlisted service code was refused with {code!r}"
    head = (
        "1 validation error detected: Value '[AmazonS3]' at 'baseRequest.serviceCodes' failed to "
        "satisfy constraint: Member must satisfy enum value set: ["
    )
    listed = _listed_values(message, head)
    assert len(listed) == len(set(listed)), f"the refusal names a service twice: {listed!r}"
    assert "AWSLambda" in listed, f"the refusal omits the accepted service AWSLambda: {listed!r}"
    assert "AmazonS3" not in listed, f"the refusal lists the refused service AmazonS3: {listed!r}"
    assert message == head + ", ".join(listed) + "]", f"refusal text was {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

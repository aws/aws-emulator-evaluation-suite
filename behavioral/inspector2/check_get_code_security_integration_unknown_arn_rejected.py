"""get-code-security-integration-unknown-arn-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-code-security-integration-unknown-arn-rejected"
GROUP = "validation"
SERVICES = ["inspector2"]

_ARN_PATTERN = (
    r"arn:(aws[a-zA-Z-]*)?:inspector2:[a-z]{2}(-gov)?-[a-z]+-\d{1}:\d{12}"
    r":codesecurity-integration/[a-f0-9-]{36}"
)
_NO_INTEGRATION = "The specified integration does not exist."
_BAD_ARN = (
    "1 validation error detected: Value at 'integrationArn' failed to satisfy constraint: "
    f"Member must satisfy regular expression pattern: {_ARN_PATTERN}"
)


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"GetCodeSecurityIntegration was expected to be refused, got {answer!r}")


def _listed_arns(inspector) -> set:
    """Every integration ARN ListCodeSecurityIntegrations returns, across all pages; each page
    must carry an ``integrations`` list whose every ARN has the documented integration shape."""
    arns: set = set()
    kwargs: dict = {}
    for _ in range(50):
        page = inspector.list_code_security_integrations(**kwargs)
        items = page.get("integrations")
        assert isinstance(items, list), f"the listing page has no integrations list: {sorted(page)!r}"
        for item in items:
            listed = item.get("integrationArn")
            assert isinstance(listed, str) and re.fullmatch(_ARN_PATTERN, listed), (
                "a listed integration ARN does not match the documented integrationArn pattern"
            )
            arns.add(listed)
        token = page.get("nextToken")
        if not token:
            return arns
        kwargs = {"nextToken": token}
    raise AssertionError("ListCodeSecurityIntegrations kept returning a nextToken after 50 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An integration ARN of the caller's account and Region that names nothing is not found, the
    same ARN with its id upper-cased fails validation, and neither read makes the ARN listable.

    Reference: https://docs.aws.amazon.com/inspector/v2/APIReference/API_GetCodeSecurityIntegration.html
    """
    inspector = ctx.client("inspector2")
    caller = ctx.client("sts").get_caller_identity()
    assert re.fullmatch(r"arn:aws[a-z-]*:(iam|sts)::\d{12}:.+", caller["Arn"]), (
        f"caller ARN has an unexpected shape: {caller['Arn']!r}"
    )
    assert re.fullmatch(r"\d{12}", caller["Account"]), "caller account is not 12 digits"
    partition = caller["Arn"].split(":")[1]
    integration_id = str(uuid.uuid4())
    arn = (
        f"arn:{partition}:inspector2:{ctx.region}:{caller['Account']}"
        f":codesecurity-integration/{integration_id}"
    )

    # Positive control: the listing succeeds for this caller with a well-shaped integrations list,
    # and the fresh ARN is not in it. The lowercase ARN read next is also the legal neighbour of the
    # upper-cased one: it passes validation and is answered not-found instead.
    before = _listed_arns(inspector)
    assert arn not in before, "a freshly generated integration ARN is already listed"

    got = _refusal(lambda: inspector.get_code_security_integration(integrationArn=arn))
    assert got == ("ResourceNotFoundException", _NO_INTEGRATION), (
        f"an unknown integration ARN answered {got!r}, expected "
        f"('ResourceNotFoundException', {_NO_INTEGRATION!r})"
    )

    upper_arn = arn.replace(integration_id, integration_id.upper())
    got = _refusal(lambda: inspector.get_code_security_integration(integrationArn=upper_arn))
    assert got == ("ValidationException", _BAD_ARN), (
        f"the ARN with an upper-cased id answered {got!r}, expected ('ValidationException', {_BAD_ARN!r})"
    )

    after = _listed_arns(inspector)
    assert arn not in after and upper_arn not in after, (
        "an integration ARN that was only read became listed by ListCodeSecurityIntegrations"
    )
    got = _refusal(lambda: inspector.get_code_security_integration(integrationArn=arn))
    assert got == ("ResourceNotFoundException", _NO_INTEGRATION), (
        f"re-reading the unknown integration ARN answered {got!r}, expected "
        f"('ResourceNotFoundException', {_NO_INTEGRATION!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""list-identities-max-items-outside-one-to-thousand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-identities-max-items-outside-one-to-thousand-rejected"
GROUP = "identities"
SERVICES = ["ses"]


def _refusal(call) -> tuple[str, str]:
    """(Code, Message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"ListIdentities was expected to refuse this page size but answered {answer!r}")


def _walk(ses, page_size: int) -> tuple[list[str], int]:
    """Every identity a NextToken walk at ``page_size`` yields, and the largest page it saw."""
    seen: list[str] = []
    largest = 0
    kwargs = {"MaxItems": page_size}
    for _ in range(50):
        page = ses.list_identities(**kwargs)
        largest = max(largest, len(page["Identities"]))
        seen.extend(page["Identities"])
        token = page.get("NextToken")
        if not token:
            return seen, largest
        kwargs = {"MaxItems": page_size, "NextToken": token}
    raise AssertionError(f"a MaxItems={page_size} walk had not ended after 50 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListIdentities takes MaxItems from 1 to 1000 inclusive: a page of 1000 lists the caller's
    identities, while 0 and 1001 are refused with InvalidParameterValue naming the bound.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_ListIdentities.html
    """
    ses = ctx.client("ses")
    own = [f"{ctx.unique_name('sim2real-lid-')}.test" for _ in range(2)]
    for domain in own:
        token = ses.verify_domain_identity(Domain=domain)["VerificationToken"]
        ctx.on_cleanup(lambda d=domain: ses.delete_identity(Identity=d))
        assert isinstance(token, str) and token, f"VerifyDomainIdentity gave token {token!r}"

    # Upper bound: a full page is accepted and still lists both identities this check owns.
    listed, largest = _walk(ses, 1000)
    missing = [d for d in own if d not in listed]
    assert not missing, f"a MaxItems=1000 walk omitted {len(missing)} of the 2 domains just created"
    assert largest <= 1000, f"a MaxItems=1000 page held {largest} identities, more than asked for"

    for bad in (1001, 0):
        got = _refusal(lambda n=bad: ses.list_identities(MaxItems=n))
        expected = (
            "InvalidParameterValue",
            f"Value {bad} for parameter MaxItems is invalid. MaxItems must be between 1 and 1000.",
        )
        assert got == expected, f"MaxItems={bad}: expected {expected!r}, got {got!r}"

    # Lower bound's legal neighbour: a page of one is accepted and holds exactly one identity.
    single = ses.list_identities(MaxItems=1)["Identities"]
    assert len(single) == 1, f"MaxItems=1 returned {len(single)} identities, expected exactly 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

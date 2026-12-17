"""list-identities-max-items-above-1000-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-identities-max-items-above-1000-rejected"
GROUP = "identity"
SERVICES = ["ses"]


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _walk_at_limit(ses) -> set:
    """Every domain identity, read 1000 to a page; each page is held to the limit."""
    seen, token = set(), None
    for _ in range(50):
        kwargs = {"IdentityType": "Domain", "MaxItems": 1000}
        if token:
            kwargs["NextToken"] = token
        page = ses.list_identities(**kwargs)
        assert len(page["Identities"]) <= 1000, (
            f"a MaxItems=1000 page held {len(page['Identities'])} identities"
        )
        seen.update(page["Identities"])
        token = page.get("NextToken")
        if not token:
            return seen
    raise AssertionError("the MaxItems=1000 walk did not end within 50 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListIdentities serves at most 1000 identities per call: MaxItems=1000 is a valid page size
    and MaxItems=1001 is refused.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_ListIdentities.html
    """
    ses = ctx.client("ses")
    domain = f"{ctx.unique_name('sim2real-maxitems-').lower()}.example.net"
    ses.verify_domain_identity(Domain=domain)
    ctx.on_cleanup(lambda d=domain: ses.delete_identity(Identity=d))

    # The limit itself: every page at MaxItems=1000 holds at most 1000, and a walk lists ours.
    deadline = time.monotonic() + 60
    while True:
        seen = _walk_at_limit(ses)
        if domain in seen:
            break
        assert time.monotonic() < deadline, f"no MaxItems=1000 walk listed {domain!r} within 60s"
        time.sleep(2)

    refused = _refusal(lambda: ses.list_identities(IdentityType="Domain", MaxItems=1001))
    assert refused == (
        "InvalidParameterValue",
        "Value 1001 for parameter MaxItems is invalid. MaxItems must be between 1 and 1000.",
    ), f"MaxItems=1001 was answered with {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

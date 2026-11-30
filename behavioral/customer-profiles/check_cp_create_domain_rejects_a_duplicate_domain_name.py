"""cp-create-domain-rejects-a-duplicate-domain-name."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cp-create-domain-rejects-a-duplicate-domain-name"
GROUP = "domain-config-rejection"
SERVICES = ["customer-profiles"]


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel.
    """
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _make_domain(ctx, **kw) -> str:
    """A fresh domain under ctx.unique_name, with its delete registered immediately."""
    cp = ctx.client("customer-profiles")
    name = ctx.unique_name("sim2real-behav-cp-")
    kw.setdefault("DefaultExpirationDays", 366)
    cp.create_domain(DomainName=name, **kw)
    ctx.on_cleanup(lambda: cp.delete_domain(DomainName=name))
    return name


def _all_domain_names(cp) -> list[str]:
    """Every domain name, hand-rolled over NextToken.

    can_paginate("list_domains") is False on this client, so get_paginator raises
    OperationNotPageableError; and the account may list more than one page, so page one
    is not the answer.
    """
    names: list[str] = []
    token = None
    while True:
        kwargs = {"MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        resp = cp.list_domains(**kwargs)
        names.extend(d["DomainName"] for d in resp.get("Items") or [])
        token = resp.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateDomain on a live name is rejected with BadRequestException and its
    exact message, and ListDomains still counts exactly one domain of that name afterward.
    """
    cp = ctx.client("customer-profiles")
    domain = _make_domain(ctx, DefaultExpirationDays=366)
    assert cp.get_domain(DomainName=domain)["DefaultExpirationDays"] == 366, (
        f"the control domain {domain!r} did not come back with the expiry it was created with"
    )

    # Break exactly one thing: create the SAME name again.
    got = _error(lambda: cp.create_domain(DomainName=domain, DefaultExpirationDays=366))
    expected_message = f"Domain {domain} already exists"
    assert got == ("BadRequestException", expected_message), (
        f"a duplicate CreateDomain({domain!r}) raised {got!r}; real AWS rejects it with "
        f"('BadRequestException', {expected_message!r})"
    )

    occurrences = _all_domain_names(cp).count(domain)
    assert occurrences == 1, (
        f"ListDomains reports {occurrences} entries named {domain!r} after a rejected duplicate "
        f"create, expected exactly 1"
    )
    assert cp.get_domain(DomainName=domain)["DefaultExpirationDays"] == 366, (
        "the rejected duplicate modified the live domain"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

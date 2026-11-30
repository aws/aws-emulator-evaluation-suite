"""cp-create-domain-rejects-a-name-outside-the-name-charset."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cp-create-domain-rejects-a-name-outside-the-name-charset"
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
    """A domain name containing dots is rejected with BadRequestException and its exact
    validation message, while the same name with hyphens is accepted and listed.
    """
    cp = ctx.client("customer-profiles")

    stem = ctx.unique_name("sim2real-behav-cp-")
    # Positive control: the same stem, entirely inside the documented charset.
    cp.create_domain(DomainName=stem, DefaultExpirationDays=366)
    ctx.on_cleanup(lambda: cp.delete_domain(DomainName=stem))
    assert stem in _all_domain_names(cp), (
        f"the control domain {stem!r} is not listed by ListDomains, so the rejection below "
        f"proves nothing"
    )

    # Break exactly one thing: hyphens become dots.
    dotted = stem.replace("-", ".")
    got = _error(lambda: cp.create_domain(DomainName=dotted, DefaultExpirationDays=366))
    expected_message = (
        f"1 validation error detected: Value '{dotted}' at 'domainName' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: ^[a-zA-Z0-9_-]+$"
    )
    assert got == ("BadRequestException", expected_message), (
        f"CreateDomain({dotted!r}) raised {got!r}; real AWS enforces ^[a-zA-Z0-9_-]+$ on the "
        f"domain name and rejects a dot with ('BadRequestException', {expected_message!r})"
    )
    assert dotted not in _all_domain_names(cp), (
        f"the rejected domain {dotted!r} is listed by ListDomains"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

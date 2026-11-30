"""list-domains-corrupt-page-token-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-domains-corrupt-page-token-rejected"
GROUP = "listing"
SERVICES = ["swf"]

_SHARED_DOMAIN = "sim2real-swf-shared"
_FORGED_TOKEN = "forged-continuation-marker"
_TOKEN_REFUSAL = ("ValidationException", "Invalid token")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListDomains refuses a nextPageToken it never issued with ValidationException 'Invalid token';
    a full listing read afterwards still reports a known domain as REGISTERED.
    """
    swf = ctx.client("swf")
    known = _ensure_shared_domain(swf)

    refusal = _refusal_of(
        lambda: swf.list_domains(registrationStatus="REGISTERED", nextPageToken=_FORGED_TOKEN)
    )
    assert refusal == _TOKEN_REFUSAL, (
        f"ListDomains with a token it never issued: expected {_TOKEN_REFUSAL!r}, got {refusal!r}"
    )

    statuses = {}
    for page in swf.get_paginator("list_domains").paginate(registrationStatus="REGISTERED"):
        for info in page["domainInfos"]:
            statuses[info["name"]] = info["status"]
    assert statuses.get(known) == "REGISTERED", (
        f"after the refused page request, a full REGISTERED listing reports {known!r} as "
        f"{statuses.get(known)!r}"
    )


def _refusal_of(call):
    """(Code, Message) of the ClientError call() raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        return error.get("Code"), error.get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {answer!r}")


def _ensure_shared_domain(swf) -> str:
    """The account's shared SWF domain, registered or restored when needed and never deprecated:
    SWF has no DeleteDomain, so a per-run domain would stay in the account."""
    try:
        status = swf.describe_domain(name=_SHARED_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        status = None
    try:
        if status is None:
            swf.register_domain(
                name=_SHARED_DOMAIN,
                workflowExecutionRetentionPeriodInDays="1",
                tags=[{"key": "sim2real:infra", "value": "swf-shared"}],
            )
        elif status == "DEPRECATED":
            swf.undeprecate_domain(name=_SHARED_DOMAIN)
    except ClientError as exc:
        # Another run registered or restored it in the meantime.
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _SHARED_DOMAIN


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

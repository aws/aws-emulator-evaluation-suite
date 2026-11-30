"""list-domains-page-size-and-invalid-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only ``not_found`` codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refuse(fn):
    """Call fn(); return its (code, message). An unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


CHECK = "list-domains-page-size-and-invalid-token-rejected"
GROUP = "listing"
SERVICES = ["swf"]

_SIZE_TOO_LARGE = (
    "ValidationException",
    "1 validation error detected: Value '1001' at 'maximumPageSize' failed to satisfy "
    "constraint: Member must have value less than or equal to 1000",
)
_BAD_TOKEN = ("ValidationException", "Invalid token")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListDomains at maximumPageSize 1000 lists this run's domains and refuses 1001; a
    nextPageToken it never issued is refused, while the genuine one still returns the next domain.
    """
    swf = ctx.client("swf")
    domain_a = ctx.unique_name("sim2real-behav-swfpgtoka-")
    swf.register_domain(name=domain_a, workflowExecutionRetentionPeriodInDays="1")
    ctx.on_cleanup(_teardown(lambda: swf.deprecate_domain(name=domain_a), "UnknownResourceFault"))
    domain_b = ctx.unique_name("sim2real-behav-swfpgtokb-")
    swf.register_domain(name=domain_b, workflowExecutionRetentionPeriodInDays="1")
    ctx.on_cleanup(_teardown(lambda: swf.deprecate_domain(name=domain_b), "UnknownResourceFault"))

    # A fresh registration may reach the listing late: poll until both of this run's domains show.
    ours = {domain_a, domain_b}
    deadline = time.monotonic() + 60.0
    while True:
        boundary = swf.list_domains(registrationStatus="REGISTERED", maximumPageSize=1000)
        listed = {d["name"] for d in boundary["domainInfos"]}
        if ours <= listed or time.monotonic() >= deadline:
            break
        time.sleep(2.0)
    assert ours <= listed, (
        f"maximumPageSize=1000 must list this run's domains {sorted(ours)!r}; "
        f"missing {sorted(ours - listed)!r}"
    )

    code, message = _refuse(
        lambda: swf.list_domains(registrationStatus="REGISTERED", maximumPageSize=1001)
    )
    assert (code, message) == _SIZE_TOO_LARGE, f"expected {_SIZE_TOO_LARGE!r}, got {(code, message)!r}"

    deadline = time.monotonic() + 60.0
    first_page = None
    while time.monotonic() < deadline:
        candidate = swf.list_domains(registrationStatus="REGISTERED", maximumPageSize=1)
        if candidate.get("nextPageToken"):
            first_page = candidate
            break
        time.sleep(2.0)
    assert first_page is not None, (
        f"no nextPageToken appeared after registering {domain_a!r} and {domain_b!r}"
    )
    genuine_token = first_page["nextPageToken"]

    code, message = _refuse(
        lambda: swf.list_domains(
            registrationStatus="REGISTERED",
            maximumPageSize=1,
            nextPageToken="sim2real-behav-not-a-genuine-token",
        )
    )
    assert (code, message) == _BAD_TOKEN, f"expected {_BAD_TOKEN!r}, got {(code, message)!r}"

    first_names = [d["name"] for d in first_page["domainInfos"]]
    assert len(first_names) == 1, f"maximumPageSize=1 must return one domain, got {first_names!r}"
    second_page = swf.list_domains(
        registrationStatus="REGISTERED", maximumPageSize=1, nextPageToken=genuine_token
    )
    second_names = [d["name"] for d in second_page["domainInfos"]]
    assert len(second_names) == 1 and second_names != first_names, (
        f"the genuine token must still continue the listing after the rejected one with exactly "
        f"one domain other than the first page's {first_names!r}, got {second_names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""list-target-domains-page-size-over-limit-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-target-domains-page-size-over-limit-rejected"
GROUP = "pagination"
SERVICES = ["securityagent"]

_DOMAIN_ID = re.compile(r"td-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _ids(page: dict) -> list:
    return [s["targetDomainId"] for s in page.get("targetDomainSummaries", [])]


def _walk_from(ctx, sa, page_size: int, token) -> list:
    """Target domain ids from ``token`` (None for the start) to the listing's end, ``page_size`` per page."""
    ids = []
    while True:
        kwargs = {"maxResults": page_size}
        if token:
            kwargs["nextToken"] = token
        page = sa.list_target_domains(**kwargs)
        batch = _ids(page)
        assert len(batch) <= page_size, f"maxResults={page_size} returned {len(batch)} items"
        ids.extend(batch)
        token = page.get("nextToken")
        if not token:
            return ids
        left = ctx.time_left()
        assert left is None or left > 30, f"ListTargetDomains still paging after {len(ids)} items"


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTargetDomains refuses a maxResults of 101 sent with a nextToken it issued, and that token
    still resumes the walk, which lists each of the caller's target domains once, as a walk at 100 does."""
    sa = ctx.client("securityagent")
    stem = ctx.unique_name("sim2real-behav-tdlimit-").lower()

    made = set()
    for label in ("north", "south"):
        out = sa.create_target_domain(
            targetDomainName=f"{label}.{stem}.example.com",
            verificationMethod="DNS_TXT",
            tags={"sim2real": CHECK},
        )
        domain_id = out["targetDomainId"]
        ctx.on_cleanup(
            _teardown(lambda d=domain_id: sa.delete_target_domain(targetDomainId=d),
                      "ResourceNotFoundException")
        )
        assert isinstance(domain_id, str) and _DOMAIN_ID.fullmatch(domain_id), (
            f"CreateTargetDomain returned the id {domain_id!r}, not td- and a UUID"
        )
        made.add(domain_id)

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 90)))
    while True:
        at_limit = _walk_from(ctx, sa, 100, None)
        if made <= set(at_limit) or time.monotonic() > deadline:
            break
        time.sleep(2)
    counts = sorted(at_limit.count(d) for d in made)
    assert counts == [1, 1], f"walking at maxResults=100 listed the two new domains {counts!r} times"

    first = sa.list_target_domains(maxResults=1)
    issued = first.get("nextToken")
    assert len(_ids(first)) == 1, f"maxResults=1 over two or more domains returned {len(_ids(first))} items"
    assert isinstance(issued, str) and issued, (
        f"a one-item page over two or more domains carried the nextToken {issued!r}"
    )

    over = _refusal(lambda: sa.list_target_domains(maxResults=101, nextToken=issued))
    assert over == ("ValidationException", "Limit cannot exceed 100"), (
        f"maxResults=101 with an issued nextToken was answered {over!r}"
    )

    walked = _ids(first) + _walk_from(ctx, sa, 1, issued)
    counts = sorted(walked.count(d) for d in made)
    assert counts == [1, 1], (
        f"the walk resumed after the refusal listed the two new domains {counts!r} times"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

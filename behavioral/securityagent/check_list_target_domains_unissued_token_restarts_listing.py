"""list-target-domains-unissued-token-restarts-listing."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-target-domains-unissued-token-restarts-listing"
GROUP = "pagination"
SERVICES = ["securityagent"]

_UNISSUED_TOKEN = "dW5pc3N1ZWQtbGlzdGluZy1jdXJzb3ItZm9yLXRhcmdldHM="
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


def _all_ids(sa) -> set:
    """Every target domain id the account lists, following nextToken to its end."""
    ids, token = set(), None
    while True:
        page = sa.list_target_domains(**({"nextToken": token} if token else {}))
        ids.update(_ids(page))
        token = page.get("nextToken")
        if not token:
            return ids


def _ids(page: dict) -> list:
    return [s["targetDomainId"] for s in page.get("targetDomainSummaries", [])]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTargetDomains answers a nextToken it never issued with the first page, the same item a
    tokenless request returns, while the token it did issue reads the next item."""
    sa = ctx.client("securityagent")
    stem = ctx.unique_name("sim2real-behav-tdcursor-").lower()

    made = set()
    for label in ("west", "east"):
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
    while not made <= _all_ids(sa):
        assert time.monotonic() < deadline, "the two new target domains never both listed"
        time.sleep(2)

    # Another tenant of the account can add or remove a domain between calls, so the relations are
    # asserted only over a sequence whose first two pages read the same before and after it.
    for _ in range(5):
        start = sa.list_target_domains(maxResults=1)
        issued = start.get("nextToken")
        assert len(_ids(start)) == 1, f"maxResults=1 over two or more domains returned {_ids(start)!r}"
        assert isinstance(issued, str) and issued, (
            f"a one-item page over two or more domains carried the nextToken {issued!r}"
        )
        assert issued != _UNISSUED_TOKEN, "the issued nextToken equals the never-issued one"
        following = sa.list_target_domains(maxResults=1, nextToken=issued)
        restarted = sa.list_target_domains(maxResults=1, nextToken=_UNISSUED_TOKEN)
        resumed = (
            sa.list_target_domains(maxResults=1, nextToken=restarted["nextToken"])
            if isinstance(restarted.get("nextToken"), str) and restarted["nextToken"] else {}
        )
        again = sa.list_target_domains(maxResults=1)
        again_next = (
            sa.list_target_domains(maxResults=1, nextToken=again["nextToken"]) if again.get("nextToken") else {}
        )
        if _ids(again) == _ids(start) and _ids(again_next) == _ids(following):
            break
        left = ctx.time_left()
        assert left is None or left > 30, "the first two pages of the listing never held still"
        time.sleep(2)
    else:
        raise AssertionError("the first two pages of the listing changed during each of five reads")

    assert len(_ids(following)) == 1 and _ids(following) != _ids(start), (
        f"the issued token read {_ids(following)!r} after the first page {_ids(start)!r}"
    )
    assert _ids(restarted) == _ids(start), (
        f"a never-issued token read {_ids(restarted)!r}; the first page holds {_ids(start)!r}"
    )
    assert isinstance(restarted.get("nextToken"), str) and restarted["nextToken"], (
        f"the restarted first page carried the nextToken {restarted.get('nextToken')!r}"
    )
    assert _ids(resumed) == _ids(following), (
        f"the restarted listing's token read {_ids(resumed)!r}, the original one {_ids(following)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

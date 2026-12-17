"""automated-reasoning-policy-list-one-per-page-matches-full-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automated-reasoning-policy-list-one-per-page-matches-full-list"
GROUP = "pagination"
SERVICES = ["bedrock"]

_POLICY_COUNT = 3


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any error but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(bedrock, page_size: int, wanted: set[str]) -> list[list[dict]]:
    """Pages ListAutomatedReasoningPolicies returns at ``page_size``, following nextToken until
    every ARN in ``wanted`` has appeared or the token runs out; other policies are not counted."""
    pages: list[list[dict]] = []
    seen: set[str] = set()
    issued: set[str] = set()
    token = None
    while True:
        kwargs = {"maxResults": page_size}
        if token:
            kwargs["nextToken"] = token
        resp = bedrock.list_automated_reasoning_policies(**kwargs)
        page = resp["automatedReasoningPolicySummaries"]
        pages.append(page)
        seen.update(s["policyArn"] for s in page)
        token = resp.get("nextToken")
        if not token or wanted <= seen:
            return pages
        if token in issued:
            raise AssertionError(f"page {len(pages)} handed back a nextToken an earlier page already issued")
        issued.add(token)


def _converged(bedrock, arns: set[str]) -> list[list[dict]]:
    """Poll the one-per-page walk until every policy this check made is on it."""
    deadline = time.monotonic() + 60
    while True:
        pages = _walk(bedrock, 1, arns)
        seen = {s["policyArn"] for page in pages for s in page}
        if arns <= seen:
            return pages
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after 60s the one-per-page listing showed {len(arns & seen)} of "
                f"{len(arns)} policies created by this check"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Listing Automated Reasoning policies one per page yields pages of at most one summary whose
    concatenation holds each policy this check created exactly once, with the same summaries a
    listing at the largest page size shows for them.
    """
    bedrock = ctx.client("bedrock")
    created: dict[str, str] = {}
    for i in range(_POLICY_COUNT):
        name = ctx.unique_name(f"sim2real-arpage{i}-")
        resp = bedrock.create_automated_reasoning_policy(
            name=name,
            description="sim2real pagination subject",
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        arn = resp["policyArn"]
        ctx.on_cleanup(
            _teardown(
                lambda a=arn: bedrock.delete_automated_reasoning_policy(policyArn=a),
                "ResourceNotFoundException",
            )
        )
        created[arn] = name

    pages = _converged(bedrock, set(created))
    oversized = [len(p) for p in pages if len(p) > 1]
    assert not oversized, f"maxResults=1 returned pages of sizes {oversized!r}"

    paged = [s["policyArn"] for page in pages for s in page]
    own_paged = [a for a in paged if a in created]
    assert sorted(own_paged) == sorted(created), (
        f"the one-per-page walk listed this check's policies {len(own_paged)} times for "
        f"{len(created)} policies; duplicates={len(own_paged) - len(set(own_paged))}"
    )

    full = [s for page in _walk(bedrock, 1000, set(created)) for s in page]
    own_full = {s["policyArn"]: s for s in full if s["policyArn"] in created}
    assert set(own_full) == set(created), (
        f"the maxResults=1000 listing held {len(own_full)} of {len(created)} policies made here"
    )
    paged_names = {s["policyArn"]: s["name"] for page in pages for s in page if s["policyArn"] in created}
    full_names = {a: s["name"] for a, s in own_full.items()}
    assert paged_names == full_names == created, (
        "summary names differ between the one-per-page and maxResults=1000 listings or from the names created: "
        f"paged={sorted(paged_names.values())!r} full={sorted(full_names.values())!r}"
    )
    versions = {s["version"] for s in own_full.values()}
    assert versions == {"DRAFT"}, f"an unfiltered listing should show DRAFT versions, got {versions!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

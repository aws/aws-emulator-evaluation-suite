"""list-lifecycle-policies-max-results-above-100-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-lifecycle-policies-max-results-above-100-rejected"
GROUP = "lifecycle-policies"
SERVICES = ["opensearchserverless"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of a refused call; an accepted one raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call was accepted: {answer!r}")


def _pages(osc, resources: list[str], page_size: int) -> list[list[str]]:
    """The policy names of each page of a filtered ListLifecyclePolicies at ``page_size``."""
    pages: list[list[str]] = []
    token = None
    for _ in range(50):
        kw = {"type": "retention", "resources": resources, "maxResults": page_size}
        if token:
            kw["nextToken"] = token
        page = osc.list_lifecycle_policies(**kw)
        pages.append([s["name"] for s in page["lifecyclePolicySummaries"]])
        token = page.get("nextToken")
        if not token:
            return pages
    raise AssertionError("ListLifecyclePolicies kept returning nextToken after 50 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListLifecyclePolicies serves a page size of 100, the model's ceiling, listing the policy an
    index filter covers, and refuses 101 with a ValidationException.
    """
    osc = ctx.client("opensearchserverless")
    coll = ctx.unique_name("logs")
    policy = ctx.unique_name("sim2real-lcpage-")
    osc.create_lifecycle_policy(
        type="retention", name=policy, description="page size subject",
        policy=json.dumps({"Rules": [{"ResourceType": "index",
                                      "Resource": [f"index/{coll}/app*"],
                                      "MinIndexRetention": "7d"}]}),
    )
    ctx.on_cleanup(_teardown(lambda: osc.delete_lifecycle_policy(type="retention", name=policy),
                             "ResourceNotFoundException"))

    index_filter = [f"index/{coll}/app-web"]
    left = ctx.time_left()
    deadline = time.monotonic() + (min(120.0, max(left - 60.0, 20.0)) if left is not None else 120.0)
    pause = 1.0
    while True:
        pages = _pages(osc, index_filter, 100)
        if any(policy in p for p in pages):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"maxResults=100 never listed the policy: {pages!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)
    assert all(len(p) <= 100 for p in pages), (
        f"a page held more than 100 policies: {[len(p) for p in pages]!r}"
    )

    code, message = _refused(lambda: osc.list_lifecycle_policies(
        type="retention", resources=index_filter, maxResults=101))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value '101' at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 100",
    ), (
        f"maxResults=101 answered {code!r}: {message!r}"
    )

    again = [n for p in _pages(osc, index_filter, 100) for n in p]
    assert again.count(policy) == 1, (
        f"after the refusal maxResults=100 should list the policy once, got {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

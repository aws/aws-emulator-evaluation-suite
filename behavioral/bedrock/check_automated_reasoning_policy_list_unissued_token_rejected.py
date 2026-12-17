"""automated-reasoning-policy-list-unissued-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automated-reasoning-policy-list-unissued-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock"]

_UNISSUED = "c2ltMnJlYWwtbmV2ZXItaXNzdWVk"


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    result.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _listed_arns(bedrock) -> set[str]:
    """Every policy ARN a full nextToken walk lists; a repeated token raises."""
    arns: set[str] = set()
    seen: set[str] = set()
    kwargs: dict = {"maxResults": 100}
    while True:
        resp = bedrock.list_automated_reasoning_policies(**kwargs)
        arns.update(s["policyArn"] for s in resp["automatedReasoningPolicySummaries"])
        token = resp.get("nextToken")
        if not token:
            return arns
        if token in seen:
            raise AssertionError("the listing handed out the same nextToken twice")
        seen.add(token)
        kwargs["nextToken"] = token


def _first_page(bedrock, created: set[str]) -> tuple[list[str], str]:
    """Once a walk lists every created policy, the first one-per-page page and its nextToken."""
    deadline = time.monotonic() + 60
    while True:
        missing = created - _listed_arns(bedrock)
        if not missing:
            resp = bedrock.list_automated_reasoning_policies(maxResults=1)
            page = [s["policyArn"] for s in resp["automatedReasoningPolicySummaries"]]
            token = resp.get("nextToken")
            assert token, f"a one-per-page listing over the created policies held {len(page)} summaries and no nextToken"
            return page, token
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(missing)} of the {len(created)} created policies never appeared in the listing")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListAutomatedReasoningPolicies refuses a nextToken it never issued with ValidationException,
    while a token it did issue continues past the first page to the same next page before and after
    the refusal.
    """
    bedrock = ctx.client("bedrock")
    created: set[str] = set()
    for i in range(2):
        resp = bedrock.create_automated_reasoning_policy(
            name=ctx.unique_name(f"sim2real-artok{i}-"),
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        arn = resp["policyArn"]
        ctx.on_cleanup(
            _teardown(
                lambda a=arn: bedrock.delete_automated_reasoning_policy(policyArn=a),
                "ResourceNotFoundException",
            )
        )
        created.add(arn)

    first_page, token = _first_page(bedrock, created)
    before = bedrock.list_automated_reasoning_policies(maxResults=1, nextToken=token)
    before_page = [s["policyArn"] for s in before["automatedReasoningPolicySummaries"]]
    assert len(before_page) == 1, f"an issued token continued with {len(before_page)} summaries, expected 1"
    assert not set(before_page) & set(first_page), "the issued token replayed the first page instead of continuing"

    got = _refusal(
        lambda: bedrock.list_automated_reasoning_policies(maxResults=1, nextToken=_UNISSUED)
    )
    assert got == ("ValidationException", "This pagination token is invalid."), (
        f"a never-issued nextToken was answered with {got!r}"
    )

    after = bedrock.list_automated_reasoning_policies(maxResults=1, nextToken=token)
    after_page = [s["policyArn"] for s in after["automatedReasoningPolicySummaries"]]
    assert after_page == before_page, (
        "the issued token continued to a different page after the refusal: "
        f"{len(after_page)} summaries, same={after_page == before_page}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

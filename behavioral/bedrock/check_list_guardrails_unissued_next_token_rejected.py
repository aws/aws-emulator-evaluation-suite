"""list-guardrails-unissued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-guardrails-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock"]

_FORGED_TOKEN = "sim2realtokenneverissuedbyaws"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _first_page_with_token(bedrock, budget_s: float = 60.0) -> dict:
    """A maxResults=1 page that carries a nextToken, once both created guardrails list."""
    deadline = time.monotonic() + budget_s
    while True:
        page = bedrock.list_guardrails(maxResults=1)
        if page.get("nextToken"):
            return page
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s}s a maxResults=1 page over two created guardrails "
                f"still carried no nextToken: {page!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListGuardrails refuses a nextToken it never issued with ValidationException, while the
    token it did issue continues the listing.
    """
    bedrock = ctx.client("bedrock")
    for i in range(2):
        created = bedrock.create_guardrail(
            name=ctx.unique_name(f"sim2real-grtok{i}-"),
            wordPolicyConfig={"wordsConfig": [{"text": f"tokenword{i}"}]},
            blockedInputMessaging="This input is not allowed.",
            blockedOutputsMessaging="This output is not allowed.",
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        ctx.on_cleanup(
            _teardown(
                lambda g=created["guardrailId"]: bedrock.delete_guardrail(guardrailIdentifier=g),
                "ResourceNotFoundException",
            )
        )

    first = _first_page_with_token(bedrock)
    assert len(first["guardrails"]) == 1, (
        f"a maxResults=1 page held {len(first['guardrails'])} guardrails"
    )

    code, message = _refusal(
        lambda: bedrock.list_guardrails(maxResults=1, nextToken=_FORGED_TOKEN)
    )
    assert (code, message) == ("ValidationException", "This pagination token is invalid."), (
        f"a forged nextToken was refused with {(code, message)!r}"
    )

    second = bedrock.list_guardrails(maxResults=1, nextToken=first["nextToken"])
    assert len(second["guardrails"]) == 1, (
        f"the issued nextToken returned {len(second['guardrails'])} guardrails, expected 1"
    )
    assert second["guardrails"][0]["id"] != first["guardrails"][0]["id"], (
        "the issued nextToken returned the first page's guardrail again"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

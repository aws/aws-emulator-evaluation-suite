"""list-prompt-routers-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-prompt-routers-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock"]


def _gone_ok(undo, *not_found: str):
    """Run ``undo`` at cleanup; only the named not-found codes count as already deleted."""

    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return runner


def _refusal(call) -> tuple:
    """(code, message) of the error ``call`` raises; a success fails the check with what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted, answering {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListPromptRouters continues from a nextToken it issued, and refuses a well-formed token it
    never issued with ValidationException instead of answering a page.
    """
    bedrock = ctx.client("bedrock")
    lite = f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.nova-lite-v1:0"
    pro = f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.nova-pro-v1:0"
    arn_shape = re.compile(
        rf"arn:aws:bedrock:{re.escape(ctx.region)}:[0-9]{{12}}:prompt-router/[a-z0-9]{{12}}"
    )

    own: set = set()
    for i in range(2):
        arn = bedrock.create_prompt_router(
            promptRouterName=ctx.unique_name(f"sim2real-router-tok{i}-"),
            models=[{"modelArn": lite}, {"modelArn": pro}],
            fallbackModel={"modelArn": lite},
            routingCriteria={"responseQualityDifference": 15.0},
            tags=[{"key": "sim2real", "value": CHECK}],
        )["promptRouterArn"]
        ctx.on_cleanup(
            _gone_ok(
                lambda a=arn: bedrock.delete_prompt_router(promptRouterArn=a),
                "ResourceNotFoundException",
            )
        )
        assert arn_shape.fullmatch(arn), (
            f"CreatePromptRouter returned a {len(arn)}-char ARN not shaped as a prompt router's"
        )
        own.add(arn)

    deadline = time.monotonic() + 60
    while True:
        first = bedrock.list_prompt_routers(type="custom", maxResults=1)
        issued = first.get("nextToken")
        if issued:
            break
        if time.monotonic() > deadline:
            raise AssertionError("two custom routers exist, yet a one-item page carried no nextToken")
        time.sleep(2)

    # Positive control: the token the service issued continues the listing.
    second = bedrock.list_prompt_routers(type="custom", maxResults=1, nextToken=issued)
    assert len(second["promptRouterSummaries"]) == 1, (
        f"the issued token answered {len(second['promptRouterSummaries'])} routers, expected 1"
    )
    assert second["promptRouterSummaries"][0]["promptRouterArn"] != (
        first["promptRouterSummaries"][0]["promptRouterArn"]
    ), "the issued token answered the same router as the first page"

    forged = base64.b64encode(f"{ctx.unique_name('page-')}:1".encode()).decode()
    assert forged != issued, "the forged token equals the issued one"
    got = _refusal(
        lambda: bedrock.list_prompt_routers(type="custom", maxResults=1, nextToken=forged)
    )
    expected = ("ValidationException", "The request contains an invalid next token")
    assert got == expected, f"an unissued token answered {got!r}"

    # The refused call left the issued token usable.
    again = bedrock.list_prompt_routers(type="custom", maxResults=1, nextToken=issued)
    assert len(again["promptRouterSummaries"]) == 1, (
        f"after the refusal the issued token answered {len(again['promptRouterSummaries'])} routers"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

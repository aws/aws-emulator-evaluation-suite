"""list-usage-profiles-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-usage-profiles-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["glue"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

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
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListUsageProfiles refuses a NextToken the service never issued, while the token it issued
    for a one-profile page carries the listing on to the next page.
    """
    glue = ctx.client("glue")
    base = ctx.unique_name("sim2real-tokup-")
    config = {"SessionConfiguration": {"idleTimeout": {"DefaultValue": "15", "MinValue": "1",
                                                       "MaxValue": "60"}}}
    own = [f"{base}-x", f"{base}-y"]
    for name in own:
        glue.create_usage_profile(Name=name, Configuration=config, Tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda n=name: glue.delete_usage_profile(Name=n),
                                 "EntityNotFoundException"))

    first = glue.list_usage_profiles(MaxResults=1)
    issued = first.get("NextToken")
    assert len(first["Profiles"]) == 1 and issued, (
        f"page one with MaxResults=1 over at least two profiles should hold one and a token: "
        f"{[p['Name'] for p in first['Profiles']]!r}, token present {bool(issued)!r}"
    )

    forged = base64.b64encode(json.dumps({"page": 2, "profile": base}).encode()).decode()
    got = _refusal(lambda: glue.list_usage_profiles(MaxResults=1, NextToken=forged))
    assert got == ("InvalidInputException", "Invalid pagination token."), (
        f"an unissued NextToken was answered with {got!r}"
    )

    second = glue.list_usage_profiles(MaxResults=1, NextToken=issued)
    pair = [p["Name"] for p in first["Profiles"] + second["Profiles"]]
    assert len(second["Profiles"]) == 1 and len(set(pair)) == 2, (
        f"the issued token should resume on a different profile; pages gave {pair!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

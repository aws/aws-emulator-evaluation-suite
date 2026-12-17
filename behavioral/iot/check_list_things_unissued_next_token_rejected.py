"""list-things-unissued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-things-unissued-next-token-rejected"
GROUP = "thing-registry-listing"
SERVICES = ["iot"]

_FORGED = "eyJvZmZzZXQiOiAiZm9yZ2VkIn0="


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
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListThings refuses a nextToken it never issued, while the token it issued for the same
    attribute filter still returns the second thing, so a listing resumes only where it left off.
    """
    iot = ctx.client("iot")
    stem = ctx.unique_name("sim2real-nt")
    batch = stem.replace("-", "_")
    names = [f"{stem}-one", f"{stem}-two"]
    for name in names:
        iot.create_thing(thingName=name, attributePayload={"attributes": {"lot": batch}})
        ctx.on_cleanup(
            _teardown(lambda n=name: iot.delete_thing(thingName=n), "ResourceNotFoundException")
        )

    query = {"attributeName": "lot", "attributeValue": batch, "maxResults": 1}
    # Wait until both things are listed under the filter before grading the token.
    deadline = time.monotonic() + 90
    while True:
        first = iot.list_things(**query)
        token = first.get("nextToken")
        if token and len(first.get("things", [])) == 1:
            second = iot.list_things(**query, nextToken=token)
            seen = [t["thingName"] for t in first["things"] + second.get("things", [])]
            if sorted(seen) == sorted(names):
                break
        if time.monotonic() > deadline:
            raise AssertionError(f"after 90 s the first page was {first!r}")
        time.sleep(2)

    got = _refusal(lambda: iot.list_things(**query, nextToken=_FORGED))
    assert got == ("InvalidRequestException", "Invalid NextToken"), f"unissued token refused with {got!r}"

    again = iot.list_things(**query, nextToken=token)
    assert [t["thingName"] for t in again.get("things", [])] == [
        t["thingName"] for t in second["things"]
    ], f"the issued token now returns {again.get('things')!r}, before {second['things']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

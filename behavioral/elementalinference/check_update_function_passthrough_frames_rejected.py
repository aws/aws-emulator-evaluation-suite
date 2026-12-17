"""update-function-passthrough-frames-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-passthrough-frames-rejected"
GROUP = "functions"
SERVICES = ["elementalinference"]

_SCENE = '{"mood": media.contextual.scene.mood}'
_FRAMES = '{"images": $count(media.frames)}'
_TRANSCRIPT = '{"chars": $length(media.transcript)}'
_REFUSED = (
    "A passthrough function invokes no model, so its request expression can't reference "
    "media.frames. Remove it, or use a Bedrock target."
)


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
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait_available(ei, fn_id: str, ctx) -> dict:
    """GetFunction once the function reports AVAILABLE, within the check's remaining time."""
    left = ctx.time_left()
    budget = 90.0 if left is None else max(10.0, min(90.0, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        fn = ei.get_function(id=fn_id)
        if fn["status"] == "AVAILABLE":
            return fn
        if time.monotonic() > deadline:
            raise AssertionError(f"function still {fn['status']!r} after {budget:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A passthrough function cannot be updated to read media.frames: the update is refused and the
    stored expression stays, while the same update reading media.transcript succeeds.
    """
    ei = ctx.client("elementalinference")
    name = ctx.unique_name("sim2real-behav-ei-fn-")

    created = ei.create_function(
        name=name, target={"passthrough": {}}, requestExpression=_SCENE, tags={"sim2real": CHECK}
    )
    fn_id = created["id"]
    ctx.on_cleanup(_teardown(lambda: ei.delete_function(id=fn_id), "ResourceNotFoundException"))
    _wait_available(ei, fn_id, ctx)

    got = _refusal(lambda: ei.update_function(id=fn_id, requestExpression=_FRAMES))
    assert got == ("ValidationException", _REFUSED), (
        f"updating a passthrough function to read media.frames gave {got!r}"
    )

    fn = _wait_available(ei, fn_id, ctx)
    assert fn["requestExpression"] == _SCENE, (
        f"the refused update changed requestExpression to {fn['requestExpression']!r}"
    )
    assert fn["contextTypes"] == ["CONTEXTUAL_METADATA"], (
        f"the refused update changed contextTypes to {fn['contextTypes']!r}"
    )

    ei.update_function(id=fn_id, requestExpression=_TRANSCRIPT)
    fn = _wait_available(ei, fn_id, ctx)
    assert fn["requestExpression"] == _TRANSCRIPT, (
        f"the media.transcript update stored {fn['requestExpression']!r}"
    )
    assert fn["contextTypes"] == ["SUBTITLES"], (
        f"the media.transcript update derived contextTypes {fn['contextTypes']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

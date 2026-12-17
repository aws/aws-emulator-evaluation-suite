"""update-function-rederives-context-types-keeps-omitted."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-rederives-context-types-keeps-omitted"
GROUP = "functions"
SERVICES = ["elementalinference"]

_SCENE = '{"summary": media.contextual.scene.summary}'
_TRANSCRIPT = '{"length": $length(media.transcript)}'
_CONSTANT = '{"kind": "heartbeat"}'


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


def _budget_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 30.0))


def _wait_available(ei, fn_id: str, budget_s: float) -> dict:
    """GetFunction once the function reports AVAILABLE; raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        fn = ei.get_function(id=fn_id)
        if fn["status"] == "AVAILABLE":
            return fn
        if time.monotonic() > deadline:
            raise AssertionError(f"function still {fn['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _wait_gone(ei, fn_id: str, budget_s: float) -> tuple[str, str]:
    """The (code, message) GetFunction answers once the deleted function is gone."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            fn = ei.get_function(id=fn_id)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted function still reads as {fn['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateFunction re-derives contextTypes from the new request expression's media paths,
    and members an update omits keep their stored values on a later GetFunction.
    """
    ei = ctx.client("elementalinference")
    name = ctx.unique_name("sim2real-behav-ei-fn-")

    created = ei.create_function(
        name=name,
        target={"passthrough": {}},
        requestExpression=_SCENE,
        description="Scene summary",
        tags={"sim2real": CHECK},
    )
    fn_id = created["id"]
    ctx.on_cleanup(_teardown(lambda: ei.delete_function(id=fn_id), "ResourceNotFoundException"))

    fn = _wait_available(ei, fn_id, _budget_s(ctx, 90))
    assert fn["contextTypes"] == ["CONTEXTUAL_METADATA"], (
        f"a media.contextual expression derived {fn['contextTypes']!r}, expected ['CONTEXTUAL_METADATA']"
    )
    assert fn["target"] == {"passthrough": {}}, f"stored target is {fn['target']!r}"
    assert fn.get("tags") == {"sim2real": CHECK}, f"stored tags are {fn.get('tags')!r}"
    assert fn.get("eventBridgeDelivery") == "DISABLED", (
        f"eventBridgeDelivery left unset reads {fn.get('eventBridgeDelivery')!r}, expected the default 'DISABLED'"
    )
    stored_arn = fn["arn"]

    def assert_omitted_kept(fn: dict, update: str) -> None:
        """Members no update names keep the values they were created with."""
        assert fn["target"] == {"passthrough": {}}, f"{update} changed target to {fn['target']!r}"
        assert fn.get("tags") == {"sim2real": CHECK}, f"{update} changed tags to {fn.get('tags')!r}"
        assert fn.get("eventBridgeDelivery") == "DISABLED", (
            f"{update} changed eventBridgeDelivery to {fn.get('eventBridgeDelivery')!r}"
        )
        assert fn["arn"] == stored_arn, f"{update} changed the function ARN"
        assert fn["name"] == name, f"{update} changed name to {fn['name']!r}"

    ei.update_function(id=fn_id, requestExpression=_TRANSCRIPT)
    fn = _wait_available(ei, fn_id, _budget_s(ctx, 90))
    assert_omitted_kept(fn, "a requestExpression-only update")
    assert fn["contextTypes"] == ["SUBTITLES"], (
        f"after switching to media.transcript contextTypes is {fn['contextTypes']!r}, expected ['SUBTITLES']"
    )
    assert fn["requestExpression"] == _TRANSCRIPT, f"stored requestExpression is {fn['requestExpression']!r}"
    assert fn["description"] == "Scene summary", (
        f"an update that omitted description changed it to {fn.get('description')!r}"
    )
    assert fn["name"] == name, f"an update that omitted name changed it to {fn['name']!r}"
    assert "responseExpression" not in fn, (
        f"a responseExpression appeared without being set: {fn.get('responseExpression')!r}"
    )

    ei.update_function(id=fn_id, description="Transcript length")
    fn = _wait_available(ei, fn_id, _budget_s(ctx, 90))
    assert fn["description"] == "Transcript length", f"description is {fn.get('description')!r}"
    assert fn["requestExpression"] == _TRANSCRIPT, (
        f"a description-only update changed requestExpression to {fn['requestExpression']!r}"
    )
    assert fn["contextTypes"] == ["SUBTITLES"], (
        f"a description-only update changed contextTypes to {fn['contextTypes']!r}"
    )
    assert_omitted_kept(fn, "a description-only update")

    ei.update_function(id=fn_id, requestExpression=_CONSTANT)
    fn = _wait_available(ei, fn_id, _budget_s(ctx, 90))
    assert fn["contextTypes"] == [], (
        f"an expression reading no media derived contextTypes {fn['contextTypes']!r}, expected []"
    )
    assert fn["description"] == "Transcript length", (
        f"a requestExpression-only update changed description to {fn.get('description')!r}"
    )
    assert_omitted_kept(fn, "the last requestExpression-only update")

    deleted = ei.delete_function(id=fn_id)
    assert deleted["id"] == fn_id, "DeleteFunction answered for a different function id"
    gone = _wait_gone(ei, fn_id, _budget_s(ctx, 90))
    assert gone == ("ResourceNotFoundException", "Resource not found"), (
        f"GetFunction after the delete gave {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""add-tags-beyond-fifty-per-parameter-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-beyond-fifty-per-parameter-rejected"
GROUP = "tagging"
SERVICES = ["ssm"]

#: The fixed number of tags one Systems Manager resource can carry.
_TAG_LIMIT = 50
#: Bounds a read-after-write poll only; a consistent target answers on the first read.
_POLL_ATTEMPTS = 10
#: AWS answers this refusal with an empty message.
_REFUSAL = ("TooManyTagsError", "")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _tags_of(ssm, name: str) -> dict[str, str]:
    rows = ssm.list_tags_for_resource(ResourceType="Parameter", ResourceId=name)["TagList"]
    return {row["Key"]: row["Value"] for row in rows}


def _settled(ssm, name: str, want: dict[str, str]) -> dict[str, str]:
    seen: dict[str, str] = {}
    for attempt in range(_POLL_ATTEMPTS):
        seen = _tags_of(ssm, name)
        if seen == want:
            return seen
        time.sleep(min(2**attempt * 0.5, 8))
    raise AssertionError(f"{name!r} never listed {len(want)} expected tags; last read {seen!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A parameter takes tags up to fifty; a fifty-first fresh key is refused and nothing is added,
    while rewriting the value of a key it already carries still succeeds at the limit.
    """
    ssm = ctx.client("ssm")
    name = f"/{ctx.unique_name('sim2real-taglimit-')}/value"

    ssm.put_parameter(
        Name=name, Value="limit", Type="String", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))

    filler = {f"slot-{i:02d}": str(i) for i in range(1, _TAG_LIMIT)}
    ssm.add_tags_to_resource(
        ResourceType="Parameter",
        ResourceId=name,
        Tags=[{"Key": k, "Value": v} for k, v in filler.items()],
    )
    full = _settled(ssm, name, {"sim2real": CHECK, **filler})
    assert len(full) == _TAG_LIMIT, f"{len(full)} tags listed at the limit, expected {_TAG_LIMIT}"

    got = _refusal(
        lambda: ssm.add_tags_to_resource(
            ResourceType="Parameter", ResourceId=name, Tags=[{"Key": "one-too-many", "Value": "x"}]
        )
    )
    assert got == _REFUSAL, f"a fifty-first tag key answered {got!r}, expected {_REFUSAL!r}"

    after_refusal = _tags_of(ssm, name)
    assert after_refusal == full, (
        f"the refused call changed the tag set: {len(after_refusal)} tags, "
        f"one-too-many present={'one-too-many' in after_refusal!r}"
    )

    ssm.add_tags_to_resource(
        ResourceType="Parameter", ResourceId=name, Tags=[{"Key": "slot-01", "Value": "rewritten"}]
    )
    rewritten = _settled(ssm, name, {**full, "slot-01": "rewritten"})
    assert len(rewritten) == _TAG_LIMIT, f"{len(rewritten)} tags after rewriting an existing key"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

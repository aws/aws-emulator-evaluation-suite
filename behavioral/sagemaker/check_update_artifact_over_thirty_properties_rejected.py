"""update-artifact-over-thirty-properties-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-artifact-over-thirty-properties-rejected"
GROUP = "validation"
SERVICES = ["sagemaker"]

_ARN = re.compile(r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:artifact/[0-9a-f]{32}$")
_ECHO = re.compile(
    r"1 validation error detected: Value '\{(.*)\}' at 'properties' failed to satisfy constraint: "
    r"Member must have length less than or equal to 30"
)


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
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _props(count: int) -> dict[str, str]:
    return {f"key{i:02d}": f"value{i:02d}" for i in range(count)}


def _poll_props(ctx, sm, arn: str, want: dict) -> None:
    """Poll DescribeArtifact until its Properties equal ``want``."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(20.0, min(90.0, (left if left is not None else 120.0) - 30.0))
    while True:
        got = sm.describe_artifact(ArtifactArn=arn).get("Properties", {})
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"artifact properties read back as {len(got)} keys: {sorted(got)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateArtifact with 31 properties is refused with a ValidationException and leaves the
    properties unchanged, while the same update with 30 properties, the documented maximum, succeeds.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_UpdateArtifact.html
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-propart-")
    created = sm.create_artifact(
        ArtifactName=name,
        Source={"SourceUri": f"https://example.com/datasets/{name}/eval.csv"},
        ArtifactType="DataSet",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn = created["ArtifactArn"]
    ctx.on_cleanup(_teardown(lambda: sm.delete_artifact(ArtifactArn=arn), "ResourceNotFound"))
    assert _ARN.match(arn), f"CreateArtifact returned an ARN of shape {arn!r}"
    _poll_props(ctx, sm, arn, {})

    too_many = _props(31)
    code, message = _refusal(lambda: sm.update_artifact(ArtifactArn=arn, Properties=too_many))
    # The message echoes the refused map in no documented order: check its entries as a set,
    # then grade the rest of the message with the map masked.
    echoed = _ECHO.fullmatch(message)
    assert echoed, f"31 properties were refused with {code!r}: {message!r}"
    entries = set(echoed.group(1).split(", "))
    assert entries == {f"{k}={v}" for k, v in too_many.items()}, (
        f"the refusal echoed {len(entries)} entries that differ from the 31 sent: {sorted(entries)!r}"
    )
    masked = message.replace(echoed.group(1), "<map>", 1)
    assert (code, masked) == (
        "ValidationException",
        "1 validation error detected: Value '{<map>}' at 'properties' failed to satisfy constraint: "
        "Member must have length less than or equal to 30",
    ), f"31 properties were refused with {(code, masked)!r}"
    _poll_props(ctx, sm, arn, {})

    accepted = sm.update_artifact(ArtifactArn=arn, Properties=_props(30))
    assert accepted["ArtifactArn"] == arn, "the 30-property update returned a different ARN"
    _poll_props(ctx, sm, arn, _props(30))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

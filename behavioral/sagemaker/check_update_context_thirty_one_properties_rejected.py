"""update-context-thirty-one-properties-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-context-thirty-one-properties-rejected"
GROUP = "lineage"
SERVICES = ["sagemaker"]

_ECHO = re.compile(r"Value '\{(.*)\}' at")
_ARN = re.compile(r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:[0-9]{12}:context/(.+)$")


def _gone_ok(undo, *codes: str):
    """Cleanup that treats only the listed codes as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; an acceptance raises with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was accepted, answering {got!r}")


def _settle(ctx, read, want, what: str):
    """Re-read until ``want(result)`` holds; raise with the last result when the wait runs out."""
    left = ctx.time_left()
    wait_budget_s = min(60.0, max(10.0, left - 30.0)) if left is not None else 60.0
    end = time.monotonic() + wait_budget_s
    while True:
        got = read()
        if want(got):
            return got
        if time.monotonic() > end:
            raise AssertionError(f"{what} never held within {wait_budget_s:.0f}s; last read {got!r}")
        time.sleep(1.0)


def _props(count: int) -> dict[str, str]:
    return {f"k{i:02d}": f"v{i:02d}" for i in range(count)}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateContext refuses a Properties map of 31 entries, one past its 30-entry bound, and
    leaves the context unchanged; the same update with 30 entries is applied.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_UpdateContext.html
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-ctxlim-")

    created = sm.create_context(
        ContextName=name,
        Source={"SourceUri": f"s3://{name}/input/index.json"},
        ContextType="Dataset",
        Description="bounded property map",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_ok(lambda: sm.delete_context(ContextName=name), "ResourceNotFound"))
    arn = created["ContextArn"]
    m = _ARN.match(arn)
    assert m and m.group(1) == name, f"CreateContext answered an ARN of unexpected shape: {arn!r}"

    got = _refusal(
        lambda: sm.update_context(
            ContextName=name, Description="over the bound", Properties=_props(31)
        )
    )
    code, message = got
    # The message echoes the map in an unspecified entry order: grade the template and the
    # echoed entries apart.
    echoed = _ECHO.search(message)
    assert echoed, f"the refusal message does not echo the sent map: {message!r}"
    pairs = dict(e.split("=", 1) for e in echoed.group(1).split(", "))
    assert pairs == _props(31), f"the refusal echoed entries {sorted(pairs.items())!r}"
    template = message[: echoed.start(1)] + "<map>" + message[echoed.end(1) :]
    want = (
        "ValidationException",
        "1 validation error detected: Value '{<map>}' at 'properties' failed to satisfy "
        "constraint: Member must have length less than or equal to 30",
    )
    assert (code, template) == want, (
        f"31 properties were refused with {(code, template)!r}, expected {want!r}"
    )

    unchanged = sm.describe_context(ContextName=name)
    assert unchanged.get("Properties", {}) == {}, (
        f"the refused update still wrote properties: {unchanged.get('Properties')!r}"
    )
    assert unchanged["Description"] == "bounded property map", (
        f"the refused update still changed the description to {unchanged['Description']!r}"
    )

    accepted = sm.update_context(
        ContextName=name, Description="at the bound", Properties=_props(30)
    )
    assert accepted["ContextArn"] == arn, (
        f"UpdateContext with 30 properties answered {accepted['ContextArn']!r}, not {arn!r}"
    )
    applied = _settle(
        ctx,
        lambda: sm.describe_context(ContextName=name),
        lambda d: d.get("Description") == "at the bound",
        "the accepted 30-entry update",
    )
    assert applied["Properties"] == _props(30), (
        f"the 30-entry update left {len(applied['Properties'])} properties: "
        f"{sorted(applied['Properties'])!r}"
    )
    assert applied["Description"] == "at the bound", (
        f"the accepted update left description {applied['Description']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

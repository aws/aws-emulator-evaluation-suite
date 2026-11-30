"""label-parameter-version-label-length-bounds-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "label-parameter-version-label-length-bounds-rejected"
GROUP = "parameter-store"
SERVICES = ["ssm"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _labels_by_version(ssm, name: str) -> dict[int, list[str]]:
    pages = ssm.get_paginator("get_parameter_history").paginate(Name=name)
    return {h["Version"]: sorted(h["Labels"]) for page in pages for h in page["Parameters"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """LabelParameterVersion refuses a label of 101 characters and an empty one, attaching nothing;
    a 100-character label attaches to the chosen version and selects it on read.
    """
    ssm = ctx.client("ssm")
    # The SDK enforces the 1-character minimum locally; the empty label must reach the service.
    raw = ctx.client("ssm", config=Config(parameter_validation=False))
    name = "/" + ctx.unique_name("sim2real-lbllen-") + "/setting"

    ssm.put_parameter(Name=name, Value="first", Type="String", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    ssm.put_parameter(Name=name, Value="second", Type="String", Overwrite=True)

    at_limit = "rel" + "x" * 97
    over_limit = at_limit + "x"
    assert (len(at_limit), len(over_limit)) == (100, 101), "labels were built wrong"

    got_over = _refusal(
        lambda: ssm.label_parameter_version(Name=name, ParameterVersion=1, Labels=[over_limit])
    )
    want_over = (
        "ValidationException",
        f"1 validation error detected: Value '[{over_limit}]' at 'labels' failed to satisfy "
        "constraint: Member must satisfy constraint: [Member must have length less than or "
        "equal to 100, Member must have length greater than or equal to 1]",
    )
    assert got_over == want_over, f"a 101-character label gave {got_over!r}, expected {want_over!r}"

    got_empty = _refusal(
        lambda: raw.label_parameter_version(Name=name, ParameterVersion=1, Labels=[""])
    )
    want_empty = (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'labels' failed to satisfy constraint: "
        "Member must satisfy constraint: [Member must have length less than or equal to 100, "
        "Member must have length greater than or equal to 1]",
    )
    assert got_empty == want_empty, f"an empty label gave {got_empty!r}, expected {want_empty!r}"

    unlabelled = _labels_by_version(ssm, name)
    assert unlabelled == {1: [], 2: []}, f"refused labels left history labels {unlabelled!r}"

    accepted = ssm.label_parameter_version(Name=name, ParameterVersion=1, Labels=[at_limit])
    assert (accepted["InvalidLabels"], accepted["ParameterVersion"]) == ([], 1), (
        f"a 100-character label was not attached cleanly: {accepted!r}"
    )
    labelled = _labels_by_version(ssm, name)
    assert labelled == {1: [at_limit], 2: []}, f"history labels after the control: {labelled!r}"

    selected = ssm.get_parameter(Name=f"{name}:{at_limit}")["Parameter"]
    assert (selected["Version"], selected["Value"]) == (1, "first"), (
        f"reading by the 100-character label returned {selected!r}, expected version 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

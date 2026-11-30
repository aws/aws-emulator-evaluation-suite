"""label-parameter-version-label-list-outside-one-to-ten-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "label-parameter-version-label-list-outside-one-to-ten-rejected"
GROUP = "parameter-store"
SERVICES = ["ssm"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call was served: {answer!r}")


def _labels_by_version(ssm, name: str) -> dict[int, list[str]]:
    """Version -> sorted labels, from the parameter's history."""
    out: dict[int, list[str]] = {}
    for page in ssm.get_paginator("get_parameter_history").paginate(Name=name):
        for entry in page["Parameters"]:
            out[entry["Version"]] = sorted(entry.get("Labels", []))
    return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """One labelling request carries 1 to 10 labels: ten attach and resolve to their version,
    while eleven or none are refused whole and the targeted version stays unlabelled.
    """
    ssm = ctx.client("ssm")
    raw = ctx.client("ssm", config=Config(parameter_validation=False))
    name = "/" + ctx.unique_name("sim2real-behav-lpv-") + "/endpoint"
    ssm.put_parameter(Name=name, Value="first-value", Type="String")
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    second = ssm.put_parameter(Name=name, Value="second-value", Type="String", Overwrite=True)
    assert second["Version"] == 2, f"the overwrite produced version {second['Version']!r}"

    ten = [f"keep-{i}" for i in range(10)]
    done = ssm.label_parameter_version(Name=name, ParameterVersion=1, Labels=ten)
    assert done.get("InvalidLabels", []) == [], f"ten labels: InvalidLabels {done['InvalidLabels']!r}"
    assert done["ParameterVersion"] == 1, f"ten labels landed on {done['ParameterVersion']!r}"
    pinned = ssm.get_parameter(Name=f"{name}:{ten[-1]}")["Parameter"]
    assert (pinned["Value"], pinned["Version"]) == ("first-value", 1), (
        f"label {ten[-1]!r} resolved to {pinned['Value']!r} at version {pinned['Version']!r}"
    )

    eleven = [f"extra-{i}" for i in range(11)]
    over = _refusal(lambda: ssm.label_parameter_version(Name=name, ParameterVersion=2, Labels=eleven))
    assert over == (
        "ValidationException",
        f"1 validation error detected: Value '[{', '.join(eleven)}]' at 'labels' failed to "
        "satisfy constraint: Member must have length less than or equal to 10",
    ), f"eleven labels answered {over!r}"

    none = _refusal(lambda: raw.label_parameter_version(Name=name, ParameterVersion=2, Labels=[]))
    assert none == (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'labels' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    ), f"an empty label list answered {none!r}"

    history = _labels_by_version(ssm, name)
    assert history == {1: sorted(ten), 2: []}, f"labels by version after the refusals: {history!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

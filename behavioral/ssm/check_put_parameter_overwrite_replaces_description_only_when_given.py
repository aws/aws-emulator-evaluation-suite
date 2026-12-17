"""put-parameter-overwrite-replaces-description-only-when-given."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-parameter-overwrite-replaces-description-only-when-given"
GROUP = "parameter-store"
SERVICES = ["ssm"]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _described(ssm, name: str) -> dict:
    """The one DescribeParameters entry for ``name``, read through an exact-name filter."""
    found = [p for page in ssm.get_paginator("describe_parameters").paginate(
        ParameterFilters=[{"Key": "Name", "Option": "Equals", "Values": [name]}])
        for p in page["Parameters"]]
    assert len(found) == 1, f"DescribeParameters found {len(found)} entries for the parameter"
    return found[0]


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """PutParameter with Overwrite replaces the value and, when one is sent, the Description;
    an overwrite without a Description keeps the one already stored, and history shows each.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_PutParameter.html
    """
    ssm = ctx.client("ssm")
    name = "/" + ctx.unique_name("sim2real-behav-ovdesc-")

    first = ssm.put_parameter(Name=name, Value="alpha", Type="String",
                              Description="first description",
                              Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    assert first["Version"] == 1, f"a new parameter started at version {first['Version']!r}"

    second = ssm.put_parameter(Name=name, Value="beta", Type="String",
                               Description="second description", Overwrite=True)
    assert second["Version"] == 2, f"the described overwrite wrote version {second['Version']!r}"
    after_second = _described(ssm, name)
    assert after_second["Description"] == "second description", (
        f"after an overwrite sending a Description it reads {after_second.get('Description')!r}"
    )

    third = ssm.put_parameter(Name=name, Value="gamma", Type="String", Overwrite=True)
    assert third["Version"] == 3, f"the bare overwrite wrote version {third['Version']!r}"
    after_third = _described(ssm, name)
    assert after_third.get("Description") == "second description", (
        f"an overwrite without a Description left {after_third.get('Description')!r}"
    )
    assert after_third["Version"] == 3, f"DescribeParameters reports {after_third['Version']!r}"

    current = ssm.get_parameter(Name=name)["Parameter"]
    assert (current["Value"], current["Version"]) == ("gamma", 3), (
        f"GetParameter reads {(current['Value'], current['Version'])!r}, expected ('gamma', 3)"
    )

    history = [(h["Version"], h["Value"], h.get("Description"))
               for page in ssm.get_paginator("get_parameter_history").paginate(Name=name)
               for h in page["Parameters"]]
    assert sorted(history) == [
        (1, "alpha", "first description"),
        (2, "beta", "second description"),
        (3, "gamma", "second description"),
    ], f"parameter history reads {sorted(history)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

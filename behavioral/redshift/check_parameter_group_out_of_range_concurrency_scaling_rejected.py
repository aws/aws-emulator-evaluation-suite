"""parameter-group-out-of-range-concurrency-scaling-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "parameter-group-out-of-range-concurrency-scaling-rejected"
GROUP = "parameter-group"
SERVICES = ["redshift"]


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """max_concurrency_scaling_clusters is range-checked (0-10): 11 is refused with the exact
    message naming the value and the range, 10 and 0 are accepted, and the catalogue advertises
    the range the server enforces.
    """
    rs = ctx.client("redshift")
    group = ctx.unique_name("sim2real-rshealth-pg-")
    rs.create_cluster_parameter_group(ParameterGroupName=group, ParameterGroupFamily="redshift-1.0",
                                      Description="Parameter group for Redshift clusters",
                                      Tags=[{"Key": "sim2real-behavioral", "Value": "true"}])
    ctx.on_cleanup(lambda: rs.delete_cluster_parameter_group(ParameterGroupName=group))
    name = "max_concurrency_scaling_clusters"

    def set_value(v: str):
        return rs.modify_cluster_parameter_group(ParameterGroupName=group, Parameters=[
            {"ParameterName": name, "ParameterValue": v}])

    set_value("1")
    meta = _param(rs, group, name)
    assert (meta["ParameterValue"], meta["Source"], meta["DataType"], meta["AllowedValues"]) == (
        "1", "user", "integer", "0-10"), f"the scenario's value and the catalogue range: {meta!r}"

    got = _error(lambda: set_value("11"))
    want = ("InvalidParameterValue",
            f"The {name} of 11 is outside of the acceptable range of {meta['AllowedValues']}")
    assert got == want, f"11 is outside 0-10 and should be refused with {want!r}, got {got!r}"
    assert _param(rs, group, name)["ParameterValue"] == "1", "the refused value must not be stored"

    for edge in ("10", "0"):
        set_value(edge)
        got = _param(rs, group, name)["ParameterValue"]
        assert got == edge, f"the in-range value {edge!r} should be stored, read {got!r}"


def _param(rs, group: str, name: str) -> dict:
    marker = None
    while True:
        resp = rs.describe_cluster_parameters(ParameterGroupName=group,
                                              **({"Marker": marker} if marker else {}))
        for p in resp.get("Parameters", []):
            if p["ParameterName"] == name:
                return p
        marker = resp.get("Marker")
        if not marker:
            raise AssertionError(f"parameter {name!r} is missing from group {group!r}")


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

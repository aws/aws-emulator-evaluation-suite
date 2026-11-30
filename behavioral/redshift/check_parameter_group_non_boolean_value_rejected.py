"""parameter-group-non-boolean-value-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "parameter-group-non-boolean-value-rejected"
GROUP = "parameter-group"
SERVICES = ["redshift"]


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A batch pairing a non-boolean require_ssl with a valid auto_mv is refused with
    InvalidParameterValue in its entirety: auto_mv is not applied, and an EXISTING require_ssl
    user override survives the refusal untouched rather than reverting toward the default.
    """
    rs = ctx.client("redshift")
    group = ctx.unique_name("sim2real-rshealth-pg-")
    rs.create_cluster_parameter_group(ParameterGroupName=group, ParameterGroupFamily="redshift-1.0",
                                      Description="Parameter group for Redshift clusters",
                                      Tags=[{"Key": "sim2real-behavioral", "Value": "true"}])
    ctx.on_cleanup(lambda: rs.delete_cluster_parameter_group(ParameterGroupName=group))

    rs.modify_cluster_parameter_group(ParameterGroupName=group, Parameters=[
        {"ParameterName": "require_ssl", "ParameterValue": "true"}])
    assert _user(rs, group) == {"require_ssl": "true"}, f"control: {_user(rs, group)!r}"

    code, message = _error(lambda: rs.modify_cluster_parameter_group(ParameterGroupName=group, Parameters=[
        {"ParameterName": "auto_mv", "ParameterValue": "false"},
        {"ParameterName": "require_ssl", "ParameterValue": "maybe"}]))
    assert code == "InvalidParameterValue", f"a non-boolean require_ssl should be InvalidParameterValue, got {code!r}"
    expected_message = "parameter value is not a valid boolean:maybe"
    assert message == expected_message, f"expected the message {expected_message!r}, got {message!r}"
    after = _user(rs, group)
    assert after == {"require_ssl": "true"}, (
        f"the refused batch must change nothing (auto_mv included), user overrides are {after!r}"
    )


def _user(rs, group: str) -> dict:
    out, marker = {}, None
    while True:
        resp = rs.describe_cluster_parameters(ParameterGroupName=group, Source="user",
                                              **({"Marker": marker} if marker else {}))
        out.update({p["ParameterName"]: p["ParameterValue"] for p in resp.get("Parameters", [])})
        marker = resp.get("Marker")
        if not marker:
            return out


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

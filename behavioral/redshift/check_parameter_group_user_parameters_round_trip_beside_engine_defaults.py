"""parameter-group-user-parameters-round-trip-beside-engine-defaults."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "parameter-group-user-parameters-round-trip-beside-engine-defaults"
GROUP = "parameter-group"
SERVICES = ["redshift"]

#: The seven user overrides applied to the group.
_PARAMS = {
    "enable_user_activity_logging": "true",
    "require_ssl": "true",
    "use_fips_ssl": "false",
    "auto_analyze": "true",
    "max_concurrency_scaling_clusters": "1",
    "enable_case_sensitive_identifier": "false",
    "auto_mv": "true",
}


@tags("axis:happy-path", "cap:c1", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Seven parameters set on a redshift-1.0 group describe as Source=user with the set values,
    while every other family parameter keeps its engine-default value in the unfiltered listing.
    """
    rs = ctx.client("redshift")
    group = ctx.unique_name("sim2real-rshealth-pg-")
    rs.create_cluster_parameter_group(ParameterGroupName=group, ParameterGroupFamily="redshift-1.0",
                                      Description="Parameter group for Redshift clusters")
    ctx.on_cleanup(lambda: rs.delete_cluster_parameter_group(ParameterGroupName=group))
    rs.modify_cluster_parameter_group(
        ParameterGroupName=group,
        Parameters=[{"ParameterName": k, "ParameterValue": v} for k, v in _PARAMS.items()])

    user = _params(rs, ParameterGroupName=group, Source="user")
    got = {p["ParameterName"]: (p["ParameterValue"], p["Source"]) for p in user}
    assert got == {k: (v, "user") for k, v in _PARAMS.items()}, (
        f"Source=user should return exactly the seven overrides, got {got!r}"
    )

    defaults = {p["ParameterName"]: p.get("ParameterValue") for p in _params(
        rs, family="redshift-1.0")}
    assert set(_PARAMS) < set(defaults), (
        f"every override must be a family parameter; family has {sorted(defaults)!r}"
    )

    every = {p["ParameterName"]: (p.get("ParameterValue"), p["Source"])
             for p in _params(rs, ParameterGroupName=group)}
    want = {k: ((_PARAMS[k], "user") if k in _PARAMS else (v, "engine-default"))
            for k, v in defaults.items()}
    assert every == want, f"the merged listing is {every!r}, expected {want!r}"


def _params(rs, family: str | None = None, **kwargs) -> list[dict]:
    """Every parameter, following Marker -- the default page size is smaller than some families."""
    out, marker = [], None
    while True:
        page_kwargs = dict(kwargs, **({"Marker": marker} if marker else {}))
        if family is not None:
            resp = rs.describe_default_cluster_parameters(ParameterGroupFamily=family, **page_kwargs)
            body = resp["DefaultClusterParameters"]
        else:
            body = rs.describe_cluster_parameters(**page_kwargs)
        out.extend(body.get("Parameters", []))
        marker = body.get("Marker")
        if not marker:
            return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

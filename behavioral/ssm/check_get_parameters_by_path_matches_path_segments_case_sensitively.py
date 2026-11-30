"""get-parameters-by-path-matches-path-segments-case-sensitively."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "get-parameters-by-path-matches-path-segments-case-sensitively"
GROUP = "parameter-hierarchy"
SERVICES = ["ssm"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Parameter names are case sensitive: /x/prod/flag and /x/Prod/flag are two parameters, and a
    path query returns only the hierarchy whose segment case matches, or nothing at all.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-paramstore-su-create.html
    """
    ssm = ctx.client("ssm")
    root = "/" + ctx.unique_name("sim2real-flint-")
    lower = f"{root}/prod/quartz-latency-mode"
    upper = f"{root}/Prod/quartz-latency-mode"
    sibling = f"{root}/prod/publish-dependency-metrics"

    # No Overwrite: a case-insensitive store would refuse the second put as ParameterAlreadyExists.
    versions = {}
    for name, value in ((lower, "degraded"), (upper, "healthy"), (sibling, "true")):
        versions[name] = ssm.put_parameter(
            Name=name, Value=value, Type="String", Tags=[{"Key": "sim2real", "Value": CHECK}]
        )["Version"]
        ctx.on_cleanup(lambda n=name: ssm.delete_parameter(Name=n))
    assert versions == {lower: 1, upper: 1, sibling: 1}, (
        f"each name differing only in case must be a new parameter at version 1, got {versions!r}"
    )

    def by_path(path, recursive):
        out = {}
        for page in ssm.get_paginator("get_parameters_by_path").paginate(
                Path=path, Recursive=recursive):
            out.update({p["Name"]: p["Value"] for p in page["Parameters"]})
        return out

    got = by_path(f"{root}/prod", False)
    assert got == {lower: "degraded", sibling: "true"}, (
        f"the lower-case level must hold exactly its own two parameters, got {got!r}"
    )
    got = by_path(f"{root}/Prod", False)
    assert got == {upper: "healthy"}, f"the capitalised level must hold only {upper!r}, got {got!r}"
    got = by_path(f"{root}/PROD", True)
    assert got == {}, f"a path matching no segment case must return nothing, got {got!r}"
    got = by_path(root, True)
    assert got == {lower: "degraded", upper: "healthy", sibling: "true"}, (
        f"a recursive query from the root must see both case variants, got {got!r}"
    )

    for name, value in ((lower, "degraded"), (upper, "healthy")):
        read = ssm.get_parameter(Name=name)["Parameter"]
        assert (read["Name"], read["Value"], read["Version"]) == (name, value, 1), (
            f"GetParameter({name!r}) must return its own value unchanged, got {read!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""cache-parameter-group-name-available-after-invalid-family-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cache-parameter-group-name-available-after-invalid-family-rejected"
GROUP = "parameter-group"
SERVICES = ["elasticache", "sts"]


def expect_error(fn, code, message):
    """Assert fn() raises exactly (code, message); an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {(code, message)!r}, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateCacheParameterGroup under an unknown family is rejected and claims no name; the
    same name then creates under a real family, with IsGlobal false and the exact account- and region-scoped ARN.
    """
    ec = ctx.client("elasticache")
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    name = ctx.unique_name("sim2real-behav-ecpg-reuse-")

    _BAD_FAMILY = (
        "InvalidParameterValue",
        "CacheParameterGroupFamily redis99 is not a valid parameter group family.",
    )
    expect_error(
        lambda: ec.create_cache_parameter_group(
            CacheParameterGroupName=name,
            CacheParameterGroupFamily="redis99",
            Description="probe for an unrecognized parameter group family",
        ),
        *_BAD_FAMILY,
    )

    _NAME_UNCLAIMED = ("CacheParameterGroupNotFound", f"CacheParameterGroup {name} not found.")
    expect_error(
        lambda: ec.describe_cache_parameter_groups(CacheParameterGroupName=name),
        *_NAME_UNCLAIMED,
    )

    created = ec.create_cache_parameter_group(
        CacheParameterGroupName=name,
        CacheParameterGroupFamily="valkey8",
        Description="accepted family reusing the rejected name",
    )["CacheParameterGroup"]
    ctx.on_cleanup(lambda: ec.delete_cache_parameter_group(CacheParameterGroupName=name))

    assert created["CacheParameterGroupFamily"] == "valkey8", (
        f"expected family valkey8, got {created['CacheParameterGroupFamily']!r}"
    )
    assert created["IsGlobal"] is False, f"expected IsGlobal False, got {created['IsGlobal']!r}"
    expected_arn = f"arn:aws:elasticache:{ctx.region}:{account_id}:parametergroup:{name}"
    assert created["ARN"] == expected_arn, f"expected ARN {expected_arn!r}, got {created['ARN']!r}"

    fetched = ec.describe_cache_parameter_groups(CacheParameterGroupName=name)["CacheParameterGroups"][0]
    assert fetched["CacheParameterGroupFamily"] == "valkey8", (
        f"expected a read-back family of valkey8, got {fetched['CacheParameterGroupFamily']!r}"
    )
    assert fetched["IsGlobal"] is False, f"expected a read-back IsGlobal False, got {fetched['IsGlobal']!r}"
    assert fetched["ARN"] == expected_arn, (
        f"expected a read-back ARN {expected_arn!r}, got {fetched['ARN']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

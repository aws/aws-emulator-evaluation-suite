"""cache-parameter-group-name-hyphen-rules-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cache-parameter-group-name-hyphen-rules-rejected"
GROUP = "validation"
SERVICES = ["elasticache"]


def _drop(fn, *gone: str):
    """A teardown calling ``fn``; only the resource's own not-found codes count as already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _listed_names(ec) -> set[str]:
    """Every parameter group name the Region lists, across all pages."""
    pages = ec.get_paginator("describe_cache_parameter_groups").paginate()
    return {g["CacheParameterGroupName"] for page in pages for g in page["CacheParameterGroups"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCacheParameterGroup refuses a name with two consecutive hyphens and one ending in a
    hyphen, creating nothing, while the same name with single inner hyphens is accepted.
    """
    ec = ctx.client("elasticache")
    stem = ctx.unique_name("sim2real-pgname-")
    legal = f"{stem}-a-b"
    candidates = {
        "double hyphen": f"{stem}--ab",
        "trailing hyphen": f"{stem}-ab-",
    }

    for label, name in candidates.items():
        attempt = _refusal(lambda n=name: ec.create_cache_parameter_group(
            CacheParameterGroupName=n, CacheParameterGroupFamily="redis7",
            Description="name rule probe", Tags=[{"Key": "sim2real", "Value": CHECK}],
        ))
        ctx.on_cleanup(
            _drop(lambda n=name: ec.delete_cache_parameter_group(CacheParameterGroupName=n),
                  "CacheParameterGroupNotFound", "InvalidParameterValue")
        )
        assert attempt == (
            "InvalidParameterValue",
            "The parameter CacheParameterGroupName is not a valid identifier. Identifiers must begin "
            "with a letter; must contain only ASCII letters, digits, and hyphens; and must not end "
            "with a hyphen or contain two consecutive hyphens.",
        ), f"{label} name: create answered {attempt!r}"
        listed = _listed_names(ec)
        assert name not in listed, f"{label} name: the refused group is listed after the refusal"

    created = ec.create_cache_parameter_group(
        CacheParameterGroupName=legal, CacheParameterGroupFamily="redis7",
        Description="name rule probe", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CacheParameterGroup"]
    ctx.on_cleanup(
        _drop(lambda: ec.delete_cache_parameter_group(CacheParameterGroupName=legal),
              "CacheParameterGroupNotFound")
    )
    assert created["CacheParameterGroupName"] == legal, f"create named the group {created['CacheParameterGroupName']!r}"
    listed = ec.describe_cache_parameter_groups(CacheParameterGroupName=legal)["CacheParameterGroups"]
    assert [g["CacheParameterGroupName"] for g in listed] == [legal], (
        f"describing the accepted name returned {[g['CacheParameterGroupName'] for g in listed]!r}"
    )
    deadline = time.monotonic() + 60.0
    while legal not in _listed_names(ec):
        assert time.monotonic() < deadline, "the accepted group never appeared in the Region's listing"
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

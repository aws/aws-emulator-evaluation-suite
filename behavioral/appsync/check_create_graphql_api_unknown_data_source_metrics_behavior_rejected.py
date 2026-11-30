"""create-graphql-api-unknown-data-source-metrics-behavior-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-graphql-api-unknown-data-source-metrics-behavior-rejected"
GROUP = "enhanced-metrics-validation"
SERVICES = ["appsync"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _apis_named(appsync, name: str) -> list[str]:
    ids: list[str] = []
    for page in appsync.get_paginator("list_graphql_apis").paginate():
        ids.extend(a["apiId"] for a in page["graphqlApis"] if a["name"] == name)
    return ids


def _metrics(behavior: str) -> dict:
    return {
        "resolverLevelMetricsBehavior": "PER_RESOLVER_METRICS",
        "dataSourceLevelMetricsBehavior": behavior,
        "operationLevelMetricsConfig": "DISABLED",
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGraphqlApi refuses a dataSourceLevelMetricsBehavior outside its two values and creates no
    API; the identical request with PER_DATA_SOURCE_METRICS creates one that reads that value back.
    """
    appsync = ctx.client("appsync")
    name = ctx.unique_name("sim2real-dsmetrics-")

    try:
        accepted = appsync.create_graphql_api(
            name=name,
            authenticationType="API_KEY",
            enhancedMetricsConfig=_metrics("ALL_DATA_SOURCE_METRICS"),
            tags={"sim2real": CHECK},
        )["graphqlApi"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        leaked = accepted["apiId"]
        ctx.on_cleanup(
            _teardown(lambda: appsync.delete_graphql_api(apiId=leaked), "NotFoundException")
        )
        raise AssertionError(
            "CreateGraphqlApi accepted dataSourceLevelMetricsBehavior 'ALL_DATA_SOURCE_METRICS'"
        )
    assert got == ("BadRequestException", "Invalid dataSourceLevelMetricsBehavior given."), (
        f"CreateGraphqlApi with dataSourceLevelMetricsBehavior 'ALL_DATA_SOURCE_METRICS' answered {got!r}"
    )
    stray = _apis_named(appsync, name)
    assert stray == [], f"the refused create left {len(stray)} API(s) under its name"

    api = appsync.create_graphql_api(
        name=name,
        authenticationType="API_KEY",
        enhancedMetricsConfig=_metrics("PER_DATA_SOURCE_METRICS"),
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )

    stored = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]["enhancedMetricsConfig"]
    assert stored == _metrics("PER_DATA_SOURCE_METRICS"), (
        f"GetGraphqlApi read enhancedMetricsConfig back as {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

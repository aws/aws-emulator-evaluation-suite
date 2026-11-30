"""graphql-api-operation-metrics-config-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "graphql-api-operation-metrics-config-outside-enum-rejected"
GROUP = "graphql-api"
SERVICES = ["appsync"]


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused_create(ctx, appsync, **request) -> tuple[str, str]:
    """(code, message) refusing CreateGraphqlApi; an API it wrongly creates is deleted, then fails."""
    try:
        created = appsync.create_graphql_api(**request)["graphqlApi"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=created["apiId"]),
                             "NotFoundException"))
    raise AssertionError(f"CreateGraphqlApi was expected to be refused but created {created!r}")


def _api_names(appsync) -> set[str]:
    return {
        api["name"]
        for page in appsync.get_paginator("list_graphql_apis").paginate()
        for api in page["graphqlApis"]
    }


def _metrics(operation_level: str) -> dict:
    return {
        "resolverLevelMetricsBehavior": "PER_RESOLVER_METRICS",
        "dataSourceLevelMetricsBehavior": "PER_DATA_SOURCE_METRICS",
        "operationLevelMetricsConfig": operation_level,
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGraphqlApi with an operationLevelMetricsConfig other than ENABLED or DISABLED is refused
    and creates no API, while ENABLED with the same other settings is stored and read back.
    """
    appsync = ctx.client("appsync")

    refused_name = ctx.unique_name("sim2real-opmetrics-refused-")
    code, message = _refused_create(
        ctx, appsync, name=refused_name, authenticationType="AWS_IAM",
        enhancedMetricsConfig=_metrics("PARTIAL"), tags={"sim2real": CHECK},
    )
    assert (code, message) == (
        "BadRequestException", "Invalid operationLevelMetricConfig given."
    ), (
        f"an unknown operationLevelMetricsConfig was answered {code!r}: {message!r}"
    )
    assert refused_name not in _api_names(appsync), (
        f"the refused CreateGraphqlApi left an API named {refused_name!r}"
    )

    stored_name = ctx.unique_name("sim2real-opmetrics-enabled-")
    api_id = appsync.create_graphql_api(
        name=stored_name, authenticationType="AWS_IAM",
        enhancedMetricsConfig=_metrics("ENABLED"), tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    stored = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]
    assert stored["name"] == stored_name, f"read back name {stored['name']!r}"
    assert stored["enhancedMetricsConfig"] == _metrics("ENABLED"), (
        f"read back enhancedMetricsConfig {stored.get('enhancedMetricsConfig')!r}"
    )
    assert stored_name in _api_names(appsync), f"{stored_name!r} is missing from ListGraphqlApis"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

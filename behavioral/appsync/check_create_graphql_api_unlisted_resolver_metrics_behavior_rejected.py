"""create-graphql-api-unlisted-resolver-metrics-behavior-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-graphql-api-unlisted-resolver-metrics-behavior-rejected"
GROUP = "graphql-apis"
SERVICES = ["appsync"]


def _metrics(resolver_behavior: str) -> dict:
    return {
        "resolverLevelMetricsBehavior": resolver_behavior,
        "dataSourceLevelMetricsBehavior": "PER_DATA_SOURCE_METRICS",
        "operationLevelMetricsConfig": "DISABLED",
    }


def _drop(call, *gone: str):
    def undo() -> None:
        try:
            call()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return undo


def _api_names(appsync) -> set[str]:
    pages = appsync.get_paginator("list_graphql_apis").paginate()
    return {api["name"] for page in pages for api in page["graphqlApis"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGraphqlApi refuses a resolverLevelMetricsBehavior outside FULL_REQUEST_RESOLVER_METRICS
    and PER_RESOLVER_METRICS and creates no API; PER_RESOLVER_METRICS is stored as sent.
    """
    appsync = ctx.client("appsync")

    def create(name: str, resolver_behavior: str) -> dict:
        api = appsync.create_graphql_api(
            name=name,
            authenticationType="AWS_IAM",
            enhancedMetricsConfig=_metrics(resolver_behavior),
            tags={"sim2real": CHECK},
        )["graphqlApi"]
        ctx.on_cleanup(
            _drop(lambda aid=api["apiId"]: appsync.delete_graphql_api(apiId=aid), "NotFoundException")
        )
        return api

    refused_name = ctx.unique_name("sim2real-resmetric-bad-")
    try:
        accepted = create(refused_name, "PER_FIELD_METRICS")
    except ClientError as err:
        code, message = err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    else:
        raise AssertionError(f"PER_FIELD_METRICS was accepted, creating {accepted!r}")
    assert code == "BadRequestException", f"PER_FIELD_METRICS drew {code!r}: {message!r}"
    assert message == "Invalid resolverLevelMetricBehavior given.", (
        f"PER_FIELD_METRICS drew the message {message!r}"
    )

    kept_name = ctx.unique_name("sim2real-resmetric-ok-")
    kept = create(kept_name, "PER_RESOLVER_METRICS")
    read = appsync.get_graphql_api(apiId=kept["apiId"])["graphqlApi"]
    assert read["enhancedMetricsConfig"] == _metrics("PER_RESOLVER_METRICS"), (
        f"GetGraphqlApi returned enhancedMetricsConfig {read.get('enhancedMetricsConfig')!r}"
    )

    # A listing may trail the create; poll until the accepted API shows up, then judge that read.
    for attempt in range(8):
        names = _api_names(appsync)
        if kept_name in names:
            break
        time.sleep(2**attempt / 4)
    assert kept_name in names, f"the accepted API {kept_name!r} is missing from ListGraphqlApis"
    assert refused_name not in names, f"the refused API {refused_name!r} appears in ListGraphqlApis"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

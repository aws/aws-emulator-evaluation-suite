"""create-data-source-metrics-config-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-data-source-metrics-config-outside-enum-rejected"
GROUP = "data-sources"
SERVICES = ["appsync"]


def _gone_ok(undo):
    """Cleanup calling ``undo``; only NotFoundException means the resource is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError instead."""
    try:
        made = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the data source was created: {made.get('dataSource')!r}")


def _source_names(appsync, api_id: str) -> set[str]:
    names: set[str] = set()
    for page in appsync.get_paginator("list_data_sources").paginate(apiId=api_id):
        names.update(ds["name"] for ds in page["dataSources"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDataSource refuses a metricsConfig outside ENABLED and DISABLED and creates nothing,
    while ENABLED and DISABLED both create the source and read back as sent.
    """
    appsync = ctx.client("appsync")

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-ds-metrics-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_graphql_api(apiId=api_id)))

    # The refused source would otherwise exist under this name; the API's delete removes it too.
    got = _refusal(
        lambda: appsync.create_data_source(
            apiId=api_id, name="unlisted_level", type="NONE", metricsConfig="PER_SOURCE"
        )
    )
    expected = ("BadRequestException", "Invalid metricsConfig for data source given.")
    assert got == expected, f"metricsConfig='PER_SOURCE': expected {expected!r}, got {got!r}"

    for name, setting in (("metrics_on", "ENABLED"), ("metrics_off", "DISABLED")):
        made = appsync.create_data_source(
            apiId=api_id, name=name, type="NONE", metricsConfig=setting
        )["dataSource"]
        ctx.on_cleanup(
            _gone_ok(lambda n=name: appsync.delete_data_source(apiId=api_id, name=n))
        )
        assert made["name"] == name, f"created data source is named {made['name']!r}, not {name!r}"
        read = appsync.get_data_source(apiId=api_id, name=name)["dataSource"]
        assert read.get("metricsConfig") == setting, (
            f"GetDataSource {name!r} reports metricsConfig {read.get('metricsConfig')!r}, "
            f"expected {setting!r}"
        )

    names = _source_names(appsync, api_id)
    assert names == {"metrics_on", "metrics_off"}, (
        f"ListDataSources on the API returned {sorted(names)!r}; expected only the two accepted "
        f"sources and not the refused one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

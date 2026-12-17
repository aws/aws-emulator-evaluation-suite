"""event-api-none-data-source-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-api-none-data-source-rejected"
GROUP = "event-api"
SERVICES = ["appsync"]

_KEY_ONLY = [{"authType": "API_KEY"}]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _source_names(appsync, api_id: str) -> list:
    names, token = [], None
    while True:
        kwargs = {"apiId": api_id, **({"nextToken": token} if token else {})}
        page = appsync.list_data_sources(**kwargs)
        names.extend(d["name"] for d in page["dataSources"])
        token = page.get("nextToken")
        if not token:
            return sorted(names)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An Event API refuses a NONE data source with BadRequestException and stores nothing, while
    the same NONE source is accepted on a GraphQL API and an HTTP source is accepted on the Event API.
    """
    appsync = ctx.client("appsync")
    event_api = appsync.create_api(
        name=ctx.unique_name("sim2real-evnone-"),
        eventConfig={
            "authProviders": _KEY_ONLY,
            "connectionAuthModes": _KEY_ONLY,
            "defaultPublishAuthModes": _KEY_ONLY,
            "defaultSubscribeAuthModes": _KEY_ONLY,
        },
        tags={"sim2real": CHECK},
    )["api"]
    event_id = event_api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=event_id), "NotFoundException"))

    graphql_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-evnone-gql-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_graphql_api(apiId=graphql_id), "NotFoundException",
    ))

    control = appsync.create_data_source(apiId=graphql_id, name="inline", type="NONE")["dataSource"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=graphql_id, name="inline"), "NotFoundException",
    ))
    assert control["type"] == "NONE", f"the GraphQL API stored the NONE source as {control['type']!r}"

    relay = appsync.create_data_source(
        apiId=event_id, name="relay", type="HTTP",
        httpConfig={"endpoint": f"https://{event_api['dns']['HTTP']}"},
    )["dataSource"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=event_id, name="relay"), "NotFoundException",
    ))
    assert relay["type"] == "HTTP", f"the Event API stored the HTTP source as {relay['type']!r}"

    def _refused_create():
        made = appsync.create_data_source(apiId=event_id, name="inline", type="NONE")
        ctx.on_cleanup(_teardown(
            lambda: appsync.delete_data_source(apiId=event_id, name="inline"), "NotFoundException",
        ))
        return made

    got = _refusal(_refused_create)
    assert got == ("BadRequestException", "NONE data sources are not supported for Event APIs."), (
        f"a NONE source on the Event API was refused with {got!r}, expected BadRequestException "
        "'NONE data sources are not supported for Event APIs.'"
    )

    missing = _refusal(lambda: appsync.get_data_source(apiId=event_id, name="inline"))
    assert missing == ("NotFoundException", "Data source inline not found"), (
        f"GetDataSource for the refused source answered {missing!r}, expected NotFoundException "
        "'Data source inline not found'"
    )
    names = _source_names(appsync, event_id)
    assert names == ["relay"], f"the Event API lists data sources {names!r}, expected only relay"
    still = appsync.get_data_source(apiId=graphql_id, name="inline")["dataSource"]
    assert still["type"] == "NONE", f"the GraphQL API's NONE source now reads {still['type']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

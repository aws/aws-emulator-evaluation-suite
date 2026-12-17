"""http-data-source-non-http-endpoint-scheme-rejected."""
from __future__ import annotations

import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-data-source-non-http-endpoint-scheme-rejected"
GROUP = "data-sources"
SERVICES = ["appsync"]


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


def _listed_names(appsync, api_id: str) -> list:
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
    """An HTTP data source accepts an https endpoint but refuses the same host under an ftp scheme
    with BadRequestException, and the refused source is never stored.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-dsscheme-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    host = urllib.parse.urlsplit(api["uris"]["GRAPHQL"]).netloc

    accepted = appsync.create_data_source(
        apiId=api_id, name="httpsTarget", type="HTTP", httpConfig={"endpoint": f"https://{host}"},
    )["dataSource"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name="httpsTarget"), "NotFoundException",
    ))
    assert accepted["httpConfig"]["endpoint"] == f"https://{host}", (
        f"the https source stored endpoint scheme "
        f"{urllib.parse.urlsplit(accepted['httpConfig']['endpoint']).scheme!r}"
    )

    def _refused_create():
        made = appsync.create_data_source(
            apiId=api_id, name="ftpTarget", type="HTTP", httpConfig={"endpoint": f"ftp://{host}"},
        )
        ctx.on_cleanup(_teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name="ftpTarget"), "NotFoundException",
        ))
        return made

    got = _refusal(_refused_create)
    assert got == ("BadRequestException", "Invalid endpoint configuration."), (
        f"an ftp:// endpoint was refused with {got!r}, expected BadRequestException "
        "'Invalid endpoint configuration.'"
    )

    missing = _refusal(lambda: appsync.get_data_source(apiId=api_id, name="ftpTarget"))
    assert missing == ("NotFoundException", "Data source ftpTarget not found"), (
        f"GetDataSource on the refused name answered {missing!r}, expected NotFoundException "
        "'Data source ftpTarget not found'"
    )
    names = _listed_names(appsync, api_id)
    assert names == ["httpsTarget"], f"ListDataSources holds {names!r}, expected only httpsTarget"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

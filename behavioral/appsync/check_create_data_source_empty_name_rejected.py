"""create-data-source-empty-name-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-data-source-empty-name-rejected"
GROUP = "data-sources"
SERVICES = ["appsync"]

# The shortest legal name: one character matching ^[_A-Za-z][_0-9A-Za-z]*$.
_SHORTEST = "Q"


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop(call, *gone: str):
    def undo() -> None:
        try:
            call()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return undo


def _source_names(appsync, api_id: str) -> list[str]:
    pages = appsync.get_paginator("list_data_sources").paginate(apiId=api_id)
    return sorted(ds["name"] for page in pages for ds in page["dataSources"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDataSource accepts a one-character name and refuses an empty one, so the API ends
    with only the one-character data source.
    """
    # Client-side validation would stop the empty name before it reached the service.
    appsync = ctx.client("appsync", config=Config(parameter_validation=False))

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-dsname-"),
        authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_drop(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    made = appsync.create_data_source(apiId=api_id, name=_SHORTEST, type="NONE")["dataSource"]
    ctx.on_cleanup(
        _drop(lambda: appsync.delete_data_source(apiId=api_id, name=_SHORTEST), "NotFoundException")
    )
    assert made["name"] == _SHORTEST and made["type"] == "NONE", (
        f"the create returned name {made.get('name')!r} and type {made.get('type')!r}"
    )

    code, message = _refusal(lambda: appsync.create_data_source(apiId=api_id, name="", type="NONE"))
    assert code == "BadRequestException", f"an empty data source name drew {code!r}: {message!r}"
    assert message == "Data source name not specified.", (
        f"an empty data source name drew the message {message!r}"
    )

    read = appsync.get_data_source(apiId=api_id, name=_SHORTEST)["dataSource"]
    assert read["type"] == "NONE", f"GetDataSource reports type {read.get('type')!r}"
    # A listing may trail the create; poll until it settles on the expected set.
    for attempt in range(8):
        names = _source_names(appsync, api_id)
        if names == [_SHORTEST]:
            break
        time.sleep(2**attempt / 4)
    assert names == [_SHORTEST], f"the API lists data sources {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

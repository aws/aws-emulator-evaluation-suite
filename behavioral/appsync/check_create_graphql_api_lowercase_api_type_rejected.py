"""create-graphql-api-lowercase-api-type-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-graphql-api-lowercase-api-type-rejected"
GROUP = "validation"
SERVICES = ["appsync"]


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create(appsync, name, api_type):
    return appsync.create_graphql_api(
        name=name, authenticationType="AWS_IAM", apiType=api_type, tags={"sim2real": CHECK}
    )["graphqlApi"]


def _graphql_names(appsync):
    names = set()
    for page in appsync.get_paginator("list_graphql_apis").paginate(apiType="GRAPHQL"):
        names.update(a["name"] for a in page["graphqlApis"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """apiType is matched case-sensitively against GRAPHQL and MERGED: 'graphql' is refused and
    creates no API, while 'GRAPHQL' creates one that reads back and lists as a GRAPHQL API.
    """
    appsync = ctx.client("appsync")
    refused_name = ctx.unique_name("sim2real-apitype-low-")
    control_name = ctx.unique_name("sim2real-apitype-up-")

    try:
        made = _create(appsync, refused_name, "graphql")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        api_id = made["apiId"]
        ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                                 "NotFoundException"))
        raise AssertionError(f"apiType 'graphql' was accepted as {made.get('apiType')!r}")
    expected = ("BadRequestException", "Invalid API type specified.")
    assert got == expected, f"apiType 'graphql' drew {got!r}"

    control = _create(appsync, control_name, "GRAPHQL")
    control_id = control["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=control_id),
                             "NotFoundException"))
    read = appsync.get_graphql_api(apiId=control_id)["graphqlApi"]
    assert read.get("apiType") == "GRAPHQL", f"GetGraphqlApi apiType is {read.get('apiType')!r}"
    assert read["name"] == control_name, "GetGraphqlApi returned another API's name"

    names = _graphql_names(appsync)
    assert control_name in names, "the GRAPHQL control API is missing from ListGraphqlApis"
    assert refused_name not in names, "the refused apiType call still produced a listed API"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

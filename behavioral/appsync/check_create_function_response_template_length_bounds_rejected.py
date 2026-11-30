"""create-function-response-template-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-response-template-length-bounds-rejected"
GROUP = "functions"
SERVICES = ["appsync"]

_TEMPLATE_MAX = 65536
_VTL_VERSION = "2018-05-29"
_REQUEST_TEMPLATE = '{"version": "2018-05-29", "payload": {}}'
_RESPONSE_HEAD = "$util.toJson($ctx.result)\n## "


def _response_template(length: int) -> str:
    """A VTL response template of exactly ``length`` characters, padded inside a line comment."""
    filler = length - len(_RESPONSE_HEAD)
    assert filler >= 0, f"cannot build a {length}-character template from the fixed head"
    return _RESPONSE_HEAD + "r" * filler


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


def _function_names(appsync, api_id: str) -> set[str]:
    pages = appsync.get_paginator("list_functions").paginate(apiId=api_id)
    return {fn["name"] for page in pages for fn in page["functions"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateFunction keeps a 65,536-character response mapping template verbatim, and refuses
    an empty one and one of 65,537 characters without creating a function for either.
    """
    # Client-side validation would stop the empty template before it reached the service.
    appsync = ctx.client("appsync", config=Config(parameter_validation=False))

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-resptmpl-"),
        authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_drop(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    source = ctx.unique_name("sim2real_resptmpl_none_")
    appsync.create_data_source(apiId=api_id, name=source, type="NONE")
    ctx.on_cleanup(
        _drop(lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException")
    )

    def create(name: str, template: str):
        return appsync.create_function(
            apiId=api_id,
            name=name,
            dataSourceName=source,
            functionVersion=_VTL_VERSION,
            requestMappingTemplate=_REQUEST_TEMPLATE,
            responseMappingTemplate=template,
        )

    at_max = _response_template(_TEMPLATE_MAX)
    kept_name = ctx.unique_name("sim2real_resptmpl_max_")
    kept = create(kept_name, at_max)["functionConfiguration"]
    ctx.on_cleanup(
        _drop(
            lambda fid=kept["functionId"]: appsync.delete_function(apiId=api_id, functionId=fid),
            "NotFoundException",
        )
    )

    stored = appsync.get_function(apiId=api_id, functionId=kept["functionId"])["functionConfiguration"]
    assert stored["responseMappingTemplate"] == at_max, (
        f"the stored response template is {len(stored['responseMappingTemplate'])} characters, "
        f"not the {_TEMPLATE_MAX}-character template that was sent"
    )

    empty_name = ctx.unique_name("sim2real_resptmpl_empty_")
    code, message = _refusal(lambda: create(empty_name, ""))
    assert code == "BadRequestException", f"an empty response template drew {code!r}: {message!r}"
    assert message == "Response mapping template not specified.", (
        f"an empty response template drew the message {message!r}"
    )

    long_name = ctx.unique_name("sim2real_resptmpl_long_")
    code, message = _refusal(lambda: create(long_name, _response_template(_TEMPLATE_MAX + 1)))
    assert code == "BadRequestException", (
        f"a {_TEMPLATE_MAX + 1}-character response template drew {code!r}: {message!r}"
    )
    assert message == "Invalid response template given, must be less than 64kb in size.", (
        f"a {_TEMPLATE_MAX + 1}-character response template drew {message!r}"
    )

    # A listing may trail the create; poll until it settles on the expected set.
    for attempt in range(8):
        names = _function_names(appsync, api_id)
        if names == {kept_name}:
            break
        time.sleep(2**attempt / 4)
    assert names == {kept_name}, (
        f"the API lists functions {sorted(names)!r}; only the one at the length ceiling should exist"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

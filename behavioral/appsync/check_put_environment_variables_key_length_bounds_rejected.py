"""put-environment-variables-key-length-bounds-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-environment-variables-key-length-bounds-rejected"
GROUP = "environment-variables"
SERVICES = ["appsync"]

_KEY_RULE = (
    "Map keys must satisfy constraint: [Member must have length less than or equal to 64, "
    "Member must have length greater than or equal to 2, "
    "Member must satisfy regular expression pattern: ^[A-Za-z]+\\w*$]"
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the put was expected to be refused, but AWS accepted it: {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stored(appsync, api_id: str) -> dict:
    return appsync.get_graphql_api_environment_variables(apiId=api_id)["environmentVariables"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Environment variable keys of 2 and 64 characters are stored, while a 1- or 65-character key
    is refused with BadRequestException and leaves the API's stored variables exactly as they were.
    """
    appsync = ctx.client("appsync")
    # The SDK refuses a 1-character key before sending; this client lets the service judge it.
    unchecked = ctx.client("appsync", config=Config(parameter_validation=False))
    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-envlen-"),
        authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )

    shortest, longest = "Ab", "Z" + "q" * 62 + "9"
    assert (len(shortest), len(longest)) == (2, 64), "boundary keys must be 2 and 64 long"
    accepted = {shortest: "two", longest: "sixty-four"}
    put = appsync.put_graphql_api_environment_variables(
        apiId=api_id, environmentVariables=accepted
    )["environmentVariables"]
    assert put == accepted, f"the put echoed {put!r}, expected {accepted!r}"
    held = _stored(appsync, api_id)
    assert held == accepted, f"GetGraphqlApiEnvironmentVariables gave {held!r}, want {accepted!r}"

    too_short, too_long = "Q", "Z" + "q" * 63 + "9"
    for key in (too_short, too_long):
        code, message = _refusal(
            lambda k=key: unchecked.put_graphql_api_environment_variables(
                apiId=api_id, environmentVariables={k: "x"}
            )
        )
        expected = (
            "BadRequestException",
            f"1 validation error detected: Value '{{{key}=x}}' at 'environmentVariables' "
            f"failed to satisfy constraint: {_KEY_RULE}",
        )
        assert (code, message) == expected, (
            f"a {len(key)}-character key gave {(code, message)!r}, expected {expected!r}"
        )
        after = _stored(appsync, api_id)
        assert after == accepted, (
            f"after refusing a {len(key)}-character key the variables are {after!r}, "
            f"expected the untouched {accepted!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

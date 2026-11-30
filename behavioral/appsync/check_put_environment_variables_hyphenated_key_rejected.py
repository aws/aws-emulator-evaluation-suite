"""put-environment-variables-hyphenated-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-environment-variables-hyphenated-key-rejected"
GROUP = "environment-variables"
SERVICES = ["appsync"]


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the put was accepted, returning {result!r}")


def _stored(appsync, api_id: str) -> dict:
    return appsync.get_graphql_api_environment_variables(apiId=api_id)["environmentVariables"]


def _stored_becomes(appsync, api_id: str, expected: dict) -> dict:
    """Read the stored set until it equals ``expected``; raise quoting the last read."""
    seen: dict = {}
    for attempt in range(8):
        seen = _stored(appsync, api_id)
        if seen == expected:
            return seen
        time.sleep(min(2**attempt, 8))
    raise AssertionError(f"the stored set stayed {seen!r}, expected {expected!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A variable key may hold only letters, digits and underscores after its first letter:
    a key with a hyphen is refused and the stored set survives, while the underscore form is taken.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-envkey-"),
        authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )

    baseline = {"STAGE_LABEL": "blue", "TIER": "standard"}
    appsync.put_graphql_api_environment_variables(apiId=api_id, environmentVariables=baseline)
    _stored_becomes(appsync, api_id, baseline)

    code, message = _refusal(
        lambda: appsync.put_graphql_api_environment_variables(
            apiId=api_id, environmentVariables={"STAGE-LABEL": "green"}
        )
    )
    assert (code, message) == (
        "BadRequestException",
        "1 validation error detected: Value '{STAGE-LABEL=green}' at 'environmentVariables' "
        "failed to satisfy constraint: Map keys must satisfy constraint: "
        "[Member must have length less than or equal to 64, "
        "Member must have length greater than or equal to 2, "
        "Member must satisfy regular expression pattern: ^[A-Za-z]+\\w*$]",
    ), f"a hyphenated key was refused with {code!r}: {message!r}"

    after_refusal = _stored(appsync, api_id)
    assert after_refusal == baseline, (
        f"the refused put still replaced the stored set: {after_refusal!r}, expected {baseline!r}"
    )

    neighbour = {"STAGE_LABEL": "green"}
    echoed = appsync.put_graphql_api_environment_variables(
        apiId=api_id, environmentVariables=neighbour
    )["environmentVariables"]
    assert echoed == neighbour, f"the underscore key put echoed {echoed!r}, expected {neighbour!r}"
    _stored_becomes(appsync, api_id, neighbour)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""update-environment-teams-remove-empty-list-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-environment-teams-remove-empty-list-rejected"
GROUP = "validation"
SERVICES = ["mwaa"]


def _refusal(fn) -> tuple[str, str]:
    """Code and message of the error ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused, yet it returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateEnvironment refuses a Teams.Remove list with no names before it looks the
    environment up, while a one-name Remove passes validation and reaches the lookup.

    Reference: https://docs.aws.amazon.com/mwaa/latest/API/API_UpdateEnvironment.html
    Reference: https://docs.aws.amazon.com/mwaa/latest/userguide/multi-team-environments.html
    """
    # The SDK's own length check would stop the empty list locally; the service must judge it.
    airflow = ctx.client("mwaa", config=Config(parameter_validation=False))
    absent_env = ctx.unique_name("sim2real-mwaa-teams-")

    one_name = _refusal(
        lambda: airflow.update_environment(Name=absent_env, Teams={"Remove": ["data-eng"]})
    )
    assert one_name == ("ResourceNotFoundException", f"Environment {absent_env} not found."), (
        f"a one-name Teams.Remove should pass validation and miss the environment; got {one_name!r}"
    )

    empty = _refusal(lambda: airflow.update_environment(Name=absent_env, Teams={"Remove": []}))
    assert empty == (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'teams.remove' failed to satisfy "
        "constraint: Member must have length greater than or equal to 1",
    ), f"an empty Teams.Remove should be refused by validation; got {empty!r}"

    lookup = _refusal(lambda: airflow.get_environment(Name=absent_env))
    assert lookup == ("ResourceNotFoundException", f"Environment {absent_env} not found."), (
        f"no environment should exist under the name the updates used; got {lookup!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

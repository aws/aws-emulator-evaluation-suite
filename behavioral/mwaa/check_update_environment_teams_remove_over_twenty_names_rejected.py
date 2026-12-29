"""update-environment-teams-remove-over-twenty-names-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-environment-teams-remove-over-twenty-names-rejected"
GROUP = "validation"
SERVICES = ["mwaa"]

_REMOVE_CAP = 20


def _refusal(fn) -> tuple[str, str]:
    """Code and message of the error ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused, yet it returned {answer!r}")


def _team_names(count: int) -> list[str]:
    return [f"squad-{n:02d}" for n in range(1, count + 1)]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateEnvironment takes at most twenty names in Teams.Remove: twenty pass validation and
    reach the environment lookup, twenty-one are refused before it.

    Reference: https://docs.aws.amazon.com/mwaa/latest/API/API_UpdateEnvironment.html
    """
    # The SDK's own length check would stop the long list locally; the service must judge it.
    airflow = ctx.client("mwaa", config=Config(parameter_validation=False))
    absent_env = ctx.unique_name("sim2real-mwaa-teamcap-")

    at_cap = _refusal(
        lambda: airflow.update_environment(
            Name=absent_env, Teams={"Remove": _team_names(_REMOVE_CAP)}
        )
    )
    assert at_cap == ("ResourceNotFoundException", f"Environment {absent_env} not found."), (
        f"{_REMOVE_CAP} names should pass validation and miss the environment; got {at_cap!r}"
    )

    past_cap_names = _team_names(_REMOVE_CAP + 1)
    past_cap = _refusal(
        lambda: airflow.update_environment(Name=absent_env, Teams={"Remove": past_cap_names})
    )
    listed = ", ".join(past_cap_names)
    assert past_cap == (
        "ValidationException",
        f"1 validation error detected: Value '[{listed}]' at 'teams.remove' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_REMOVE_CAP}",
    ), f"{_REMOVE_CAP + 1} names should be refused by validation; got {past_cap!r}"

    lookup = _refusal(lambda: airflow.get_environment(Name=absent_env))
    assert lookup == ("ResourceNotFoundException", f"Environment {absent_env} not found."), (
        f"no environment should exist under the name the updates used; got {lookup!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

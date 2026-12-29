"""create-environment-teams-over-twenty-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-environment-teams-over-twenty-rejected"
GROUP = "validation"
SERVICES = ["mwaa"]

TEAM_LIMIT = 20


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateEnvironment refuses a Teams map of 21 entries, one past its 20-team bound, naming every
    entry it was sent, while 20 entries pass the bound and reach subnet verification; no environment
    exists under the requested name afterwards.

    Reference: https://docs.aws.amazon.com/mwaa/latest/userguide/multi-team-environments.html
    """
    mwaa = ctx.client("mwaa")
    iam = ctx.client("iam")
    env_name = ctx.unique_name("sim2real-mwaa-teams-")
    role_name = ctx.unique_name("sim2real-mwaa-teams-role-")
    bucket_arn = "arn:aws:s3:::" + ctx.unique_name("sim2real-mwaa-teams-dags-").lower()

    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_airflow_trust()),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"
    )

    teams = {
        f"crew-{n:02d}": {"SourceBucketArn": bucket_arn, "DagS3Path": f"teams/crew-{n:02d}"}
        for n in range(TEAM_LIMIT + 1)
    }
    # Subnet ids that do not exist: whatever answers, no environment can be provisioned.
    request = {
        "Name": env_name,
        "ExecutionRoleArn": role_arn,
        "SourceBucketArn": bucket_arn,
        "DagS3Path": "dags",
        "NetworkConfiguration": {
            "SubnetIds": ["subnet-0aaaaaaaaaaaaaaa1", "subnet-0aaaaaaaaaaaaaaa2"],
            "SecurityGroupIds": ["sg-0aaaaaaaaaaaaaaa1"],
        },
        "Teams": teams,
    }
    ctx.on_cleanup(
        _gone_ok(lambda: mwaa.delete_environment(Name=env_name), "ResourceNotFoundException")
    )
    code, message = _refusal_once_role_visible(ctx, lambda: mwaa.create_environment(**request))

    prefix = "1 validation error detected: Value '{"
    suffix = (
        "}' at 'teams' failed to satisfy constraint: "
        f"Member must have length less than or equal to {TEAM_LIMIT}"
    )
    assert code == "ValidationException", f"expected ValidationException, got {code!r}: {message!r}"
    assert message.startswith(prefix) and message.endswith(suffix), f"message {message!r}"
    rendered = message[len(prefix) : -len(suffix)]
    listed = {part if part.endswith(")") else part + ")" for part in rendered.split("), ")}
    expected = {
        f"{team}=TeamConfig(sourceBucketArn={cfg['SourceBucketArn']}, dagS3Path={cfg['DagS3Path']})"
        for team, cfg in teams.items()
    }
    assert listed == expected, (
        f"refusal lists {len(listed)} entries; missing {sorted(expected - listed)[:3]!r}, "
        f"unexpected {sorted(listed - expected)[:3]!r}"
    )

    # Legal neighbour: the first 20 entries pass the bound and the request is refused for its subnets.
    at_limit = dict(request, Teams=dict(list(teams.items())[:TEAM_LIMIT]))
    assert len(at_limit["Teams"]) == TEAM_LIMIT, f"the neighbour holds {len(at_limit['Teams'])} teams"
    near_code, near_message = _refusal_once_role_visible(ctx, lambda: mwaa.create_environment(**at_limit))
    assert (near_code, near_message) == (
        "ValidationException",
        "Provided subnet IDs could not be verified. Please check if the subnet IDs are correct "
        "and you have the required permissions to read their details.",
    ), (
        f"CreateEnvironment with {TEAM_LIMIT} teams answered {(near_code, near_message)!r}"
    )

    # Effect absent: the refused create left no environment behind.
    get_code, get_message = _refusal(lambda: mwaa.get_environment(Name=env_name))
    assert (get_code, get_message) == (
        "ResourceNotFoundException",
        f"Environment {env_name} not found.",
    ), f"after the refusal GetEnvironment answered {(get_code, get_message)!r}"

    # Control: the service answers an ordinary read, and no page of it names the refused environment.
    listed_names = []
    for page in mwaa.get_paginator("list_environments").paginate(PaginationConfig={"PageSize": 25}):
        assert isinstance(page.get("Environments"), list), f"ListEnvironments page {page!r}"
        listed_names.extend(page["Environments"])
    assert env_name not in listed_names, "the refused environment is listed"


def _airflow_trust():
    """Trust policy letting the MWAA service principals assume the role."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": ["airflow.amazonaws.com", "airflow-env.amazonaws.com"]},
                "Action": "sts:AssumeRole",
            }
        ],
    }


def _gone_ok(delete, *missing_codes):
    """Cleanup callable: a delete answering one of the not-found codes is done; any other error raises."""

    def undo():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return undo


def _refusal(call):
    """(code, message) of the error call() raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _refusal_once_role_visible(ctx, call):
    """_refusal(call), repeated (at most 8 tries) while the refusal is about the new role propagating."""
    for attempt in range(8):
        code, message = _refusal(call)
        about_role = "role" in message.lower() and "teams" not in message
        left = ctx.time_left()
        if not about_role or attempt == 7 or (left is not None and left < 60):
            return code, message
        time.sleep(min(2 ** attempt, 15))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""explicit-deny-on-list-environments-overrides-wildcard-allow-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "explicit-deny-on-list-environments-overrides-wildcard-allow-rejected"
GROUP = "authorization"
SERVICES = ["iam", "interconnect", "sts"]

_POLICY = "environment-browser"
_READS = {"Effect": "Allow", "Action": ["interconnect:List*", "interconnect:Get*"],
          "Resource": "*"}
_BLOCK = {"Effect": "Deny", "Action": "interconnect:ListEnvironments", "Resource": "*"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_admitted(call, what: str, refused_code: str):
    """Retry while ``refused_code`` answers: an edited role policy reaches STS after a delay."""
    pause = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != refused_code or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError(f"{what} kept being refused")


def _denial(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; raises if it is admitted."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be denied, yet answered {out!r}")


def _environment_ids(client) -> list[str]:
    pages = client.get_paginator("list_environments").paginate()
    return sorted(e["environmentId"] for page in pages for e in page["environments"])


def _doc(*statements: dict) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Deny on interconnect:ListEnvironments beats the role's interconnect:List* Allow, while
    GetEnvironment still answers; dropping the Deny lets the same session list environments.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    ic = ctx.client("interconnect")

    expected_ids = _environment_ids(ic)
    assert expected_ids, "the Region should offer at least one Interconnect environment"
    env_id = expected_ids[0]

    role = ctx.unique_name("sim2real-xsvc-icd-")[:64]
    trust = _doc({"Effect": "Allow", "Action": "sts:AssumeRole",
                  "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}})
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole should return the role's ARN in this account; got {role_arn!r}")
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=_doc(_READS, _BLOCK))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY), "NoSuchEntity"))

    assumed = _until_admitted(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="environment-browser",
                                DurationSeconds=900),
        "AssumeRole", "AccessDenied")
    creds = assumed["Credentials"]
    browser = ctx.client("interconnect", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    session_arn = assumed["AssumedRoleUser"]["Arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:sts::{ctx.account}:assumed-role/{re.escape(role)}/environment-browser",
        session_arn), f"AssumeRole should name the role and session; got {session_arn!r}"

    got = _until_admitted(lambda: browser.get_environment(id=env_id),
                          "GetEnvironment as the role", "AccessDeniedException")
    assert got["environment"]["environmentId"] == env_id, (
        f"GetEnvironment under the Allow should describe {env_id!r}; got {got['environment']!r}")

    refused = _denial(browser.list_environments)
    assert refused == (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: interconnect:ListEnvironments "
        "with an explicit deny in an identity-based policy",
    ), f"the explicit Deny should win over interconnect:List*; got {refused!r}"

    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=_doc(_READS))
    kept = iam.get_role_policy(RoleName=role, PolicyName=_POLICY)["PolicyDocument"]
    assert [s["Effect"] for s in kept["Statement"]] == ["Allow"], (
        f"the role policy should now hold only the Allow; got {kept!r}")

    listed = _until_admitted(lambda: _environment_ids(browser),
                             "ListEnvironments once the Deny is gone", "AccessDeniedException")
    assert listed == expected_ids, (
        f"without the Deny the role should list the Region's environments {expected_ids!r}; "
        f"got {listed!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

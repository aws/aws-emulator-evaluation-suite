"""list-deployment-groups-unissued-next-token-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-deployment-groups-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["codedeploy", "iam"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_BAD_TOKEN_MESSAGE = "Invalid continuation token. The token does not correspond to a valid request."
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "codedeploy.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_ROLE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["ec2:DescribeInstances", "tag:GetResources"],
        "Resource": "*",
    }],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _delete_role(iam, role: str) -> None:
    iam.delete_role_policy(RoleName=role, PolicyName="describe")
    iam.delete_role(RoleName=role)


def _create_group(cd, app: str, group: str, role_arn: str) -> None:
    """Create the group, retrying while the new role is not yet assumable by the service."""
    for attempt in range(10):
        try:
            cd.create_deployment_group(
                applicationName=app, deploymentGroupName=group, serviceRoleArn=role_arn,
                tags=[_TAG],
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _all_groups(cd, app: str) -> list[str]:
    """Every deployment group of ``app``, following nextToken to the end."""
    groups: list[str] = []
    params: dict = {"applicationName": app}
    while True:
        page = cd.list_deployment_groups(**params)
        groups.extend(page.get("deploymentGroups", []))
        token = page.get("nextToken")
        if not token:
            return groups
        params = {"applicationName": app, "nextToken": token}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListDeploymentGroups refuses a nextToken it never issued with InvalidNextTokenException,
    while following its own tokens yields exactly the application's groups, none twice.
    """
    cd = ctx.client("codedeploy")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-cdgrp-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST), Tags=[_TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="describe",
                        PolicyDocument=json.dumps(_ROLE_POLICY))
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))

    app = ctx.unique_name("sim2real-cdgrp-app-")
    cd.create_application(applicationName=app, computePlatform="Server", tags=[_TAG])
    ctx.on_cleanup(
        _teardown(lambda: cd.delete_application(applicationName=app),
                  "ApplicationDoesNotExistException")
    )

    groups = [ctx.unique_name(f"sim2real-cdgrp-{i}-") for i in range(3)]
    for group in groups:
        _create_group(cd, app, group, role_arn)
        ctx.on_cleanup(
            _teardown(
                lambda g=group: cd.delete_deployment_group(
                    applicationName=app, deploymentGroupName=g),
                "ApplicationDoesNotExistException", "DeploymentGroupDoesNotExistException",
            )
        )

    listed = _all_groups(cd, app)
    assert sorted(listed) == sorted(groups), (
        f"the paged listing of the application's groups is {sorted(listed)!r}, "
        f"expected exactly {sorted(groups)!r}"
    )

    got = _refusal(lambda: cd.list_deployment_groups(
        applicationName=app, nextToken="page-marker-this-caller-never-received"))
    assert got == ("InvalidNextTokenException", _BAD_TOKEN_MESSAGE), (
        f"an unissued nextToken was answered with {got!r}"
    )

    # The identical call without the forged token still serves every group.
    relisted = _all_groups(cd, app)
    assert sorted(relisted) == sorted(groups), (
        f"after the refusal the listing is {sorted(relisted)!r}, expected {sorted(groups)!r}"
    )

    cd.delete_deployment_group(applicationName=app, deploymentGroupName=groups[0])
    deadline = time.monotonic() + 60
    remaining = _all_groups(cd, app)
    while groups[0] in remaining and time.monotonic() < deadline:
        time.sleep(2)
        remaining = _all_groups(cd, app)
    assert sorted(remaining) == sorted(groups[1:]), (
        f"after deleting one group the listing is {sorted(remaining)!r}, "
        f"expected {sorted(groups[1:])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""provider-type-condition-denies-create-for-other-provider-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "provider-type-condition-denies-create-for-other-provider-rejected"
GROUP = "cross-service"
SERVICES = ["codeconnections", "iam", "sts"]

_DENIED = "AccessDeniedException"
_SESSION = "sim2real-provider-scope"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _policy(providers: list[str]) -> str:
    """Create connections only for ``providers``; tag what is created."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "codeconnections:CreateConnection",
                "Resource": "*",
                "Condition": {"StringEquals": {"codeconnections:ProviderType": providers}},
            },
            {"Effect": "Allow", "Action": "codeconnections:TagResource", "Resource": "*"},
        ],
    })


def _scoped_client(ctx, role_arn: str):
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            creds = sts.assume_role(
                RoleArn=role_arn, RoleSessionName=_SESSION, DurationSeconds=900
            )["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    return ctx.client("codeconnections", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _create_once_allowed(ctx, scoped, admin, provider: str, name: str) -> str:
    """Create through ``scoped``, retrying only the denial a fresh policy shows while it propagates."""
    for attempt in range(10):
        try:
            arn = scoped.create_connection(
                ProviderType=provider, ConnectionName=name,
                Tags=[{"Key": "sim2real", "Value": "provider-scope"}],
            )["ConnectionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _DENIED or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: admin.delete_connection(ConnectionArn=a),
                                 "ResourceNotFoundException"))
        return arn
    raise AssertionError("unreachable")


def _names(admin, provider: str) -> set[str]:
    names: set[str] = set()
    token = None
    while True:
        kwargs = {"ProviderTypeFilter": provider, "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = admin.list_connections(**kwargs)
        names.update(c["ConnectionName"] for c in page.get("Connections", []))
        token = page.get("NextToken")
        if not token:
            return names


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A role allowed CreateConnection only under a codeconnections:ProviderType condition
    creates a connection for the named provider, is refused one for another provider with no
    connection made, and creates it once the condition names that provider too.
    """
    iam = ctx.client("iam")
    admin = ctx.client("codeconnections")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    role = ctx.unique_name("sim2real-ccprov-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "provider-scope"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="scope", PolicyDocument=_policy(["Bitbucket"]))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="scope"), "NoSuchEntity"
    ))

    scoped = _scoped_client(ctx, role_arn)

    allowed_name = ctx.unique_name("sim2real-ccb-")
    allowed_arn = _create_once_allowed(ctx, scoped, admin, "Bitbucket", allowed_name)
    allowed = admin.get_connection(ConnectionArn=allowed_arn)["Connection"]
    assert (allowed["ConnectionName"], allowed["ProviderType"]) == (allowed_name, "Bitbucket"), (
        f"the permitted create made {allowed!r}"
    )

    denied_name = ctx.unique_name("sim2real-ccg-")
    try:
        made = scoped.create_connection(
            ProviderType="GitHub", ConnectionName=denied_name,
            Tags=[{"Key": "sim2real", "Value": "provider-scope"}],
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        leaked = made["ConnectionArn"]
        ctx.on_cleanup(_teardown(lambda: admin.delete_connection(ConnectionArn=leaked),
                                 "ResourceNotFoundException"))
        raise AssertionError(f"a GitHub create outside the ProviderType condition succeeded: {made!r}")
    principal = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"
    expected = (
        _DENIED,
        f"User: {principal} is not authorized to perform: codeconnections:CreateConnection "
        f"on resource: arn:{partition}:codeconnections:{ctx.region}:{ctx.account}:* because no identity-based policy allows the codeconnections:CreateConnection action",
    )
    assert got == expected, f"a GitHub create outside the condition answered {got!r}, expected {expected!r}"

    github = _names(admin, "GitHub")
    assert denied_name not in github, (
        f"the refused create still left a GitHub connection named {denied_name!r}"
    )

    iam.put_role_policy(
        RoleName=role, PolicyName="scope", PolicyDocument=_policy(["Bitbucket", "GitHub"])
    )
    restored_arn = _create_once_allowed(ctx, scoped, admin, "GitHub", denied_name)
    restored = admin.get_connection(ConnectionArn=restored_arn)["Connection"]
    assert (restored["ConnectionName"], restored["ProviderType"], restored["ConnectionStatus"]) == (
        denied_name, "GitHub", "PENDING"), (
        f"the create allowed once the condition named GitHub made {restored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

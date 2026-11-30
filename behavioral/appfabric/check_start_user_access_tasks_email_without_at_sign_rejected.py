"""start-user-access-tasks-email-without-at-sign-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-user-access-tasks-email-without-at-sign-rejected"
GROUP = "validation"
SERVICES = ["appfabric"]

# AppFabric serves us-east-1, eu-west-1 and ap-northeast-1 only.
_REGION = "us-east-1"
_EMAIL_PATTERN = r"[a-zA-Z0-9.!#$%&’*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*"


def _rejection(call):
    """Return the refusal's (code, message); raise when ``call`` succeeds."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted where a refusal was expected: {reply!r}")


def _drop_bundle(af, arn):
    try:
        af.delete_app_bundle(appBundleIdentifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:appfabric-app-bundle")
def run(ctx) -> None:
    """StartUserAccessTasks requires the email to match local@domain: the address with its
    at-sign replaced by a dot is refused, while the well-formed address is accepted."""
    af = ctx.client("appfabric", region=_REGION)
    bundle = af.create_app_bundle(
        clientToken=str(uuid.uuid4()), tags=[{"key": "sim2real", "value": CHECK}]
    )["appBundle"]["arn"]
    ctx.on_cleanup(lambda b=bundle: _drop_bundle(af, b))

    local = ctx.unique_name("sim2real-user-")
    good = f"{local}@example.com"
    bad = f"{local}.example.com"

    accepted = af.start_user_access_tasks(appBundleIdentifier=bundle, email=good)
    assert accepted["ResponseMetadata"]["HTTPStatusCode"] == 201, (
        f"the well-formed address answered HTTP {accepted['ResponseMetadata']['HTTPStatusCode']}"
    )
    assert accepted["userAccessTasksList"] == [], (
        f"a bundle with no app authorizations started tasks: {accepted['userAccessTasksList']!r}"
    )

    got = _rejection(lambda: af.start_user_access_tasks(appBundleIdentifier=bundle, email=bad))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'email' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {_EMAIL_PATTERN}",
    )
    assert got == expected, f"an address without '@' answered {got!r}, expected {expected!r}"

    again = af.start_user_access_tasks(appBundleIdentifier=bundle, email=good)
    assert again["userAccessTasksList"] == [], (
        f"the well-formed address no longer answers an empty task list: {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

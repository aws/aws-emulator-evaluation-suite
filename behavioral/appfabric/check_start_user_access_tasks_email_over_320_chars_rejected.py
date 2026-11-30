"""start-user-access-tasks-email-over-320-chars-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-user-access-tasks-email-over-320-chars-rejected"
GROUP = "validation"
SERVICES = ["appfabric"]

# AppFabric serves us-east-1, eu-west-1 and ap-northeast-1 only.
_REGION = "us-east-1"
_MAX_EMAIL = 320
_DOMAIN = "@example.com"


def _refused_with(call):
    """``call``'s error code and message; it is a failure for ``call`` to succeed."""
    try:
        value = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"no refusal: the call returned {value!r}")


def _remove_bundle(af, arn):
    try:
        af.delete_app_bundle(appBundleIdentifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _address(length):
    """A local@example.com address of exactly ``length`` characters."""
    return "u" * (length - len(_DOMAIN)) + _DOMAIN


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:appfabric-app-bundle")
def run(ctx) -> None:
    """StartUserAccessTasks caps the email at 320 characters: an address of exactly 320 is
    accepted and one of 321 is refused with a length constraint error."""
    af = ctx.client("appfabric", region=_REGION)
    bundle = af.create_app_bundle(
        clientToken=str(uuid.uuid4()), tags=[{"key": "sim2real", "value": CHECK}]
    )["appBundle"]["arn"]
    ctx.on_cleanup(lambda b=bundle: _remove_bundle(af, b))

    at_limit = _address(_MAX_EMAIL)
    over = _address(_MAX_EMAIL + 1)
    assert (len(at_limit), len(over)) == (320, 321), (len(at_limit), len(over))

    ok = af.start_user_access_tasks(appBundleIdentifier=bundle, email=at_limit)
    assert ok["ResponseMetadata"]["HTTPStatusCode"] == 201, (
        f"a 320-character address answered HTTP {ok['ResponseMetadata']['HTTPStatusCode']}"
    )
    assert ok["userAccessTasksList"] == [], (
        f"a bundle with no app authorizations started tasks: {ok['userAccessTasksList']!r}"
    )

    got = _refused_with(lambda: af.start_user_access_tasks(appBundleIdentifier=bundle, email=over))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'email' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX_EMAIL}",
    )
    assert got == expected, f"a 321-character address answered {got!r}, expected {expected!r}"

    read = af.get_app_bundle(appBundleIdentifier=bundle)["appBundle"]
    assert read["arn"] == bundle, f"GetAppBundle returned arn {read.get('arn')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

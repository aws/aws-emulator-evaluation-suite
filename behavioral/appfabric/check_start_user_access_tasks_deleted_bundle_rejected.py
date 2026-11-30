"""start-user-access-tasks-deleted-bundle-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-user-access-tasks-deleted-bundle-rejected"
GROUP = "lifecycle"
SERVICES = ["appfabric"]

# AppFabric serves us-east-1, eu-west-1 and ap-northeast-1 only.
_REGION = "us-east-1"


def _code_and_message(call):
    """What ``call`` is refused with, as (code, message); success raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call succeeded but a refusal was expected: {result!r}")


def _unbundle(af, arn):
    try:
        af.delete_app_bundle(appBundleIdentifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:appfabric-app-bundle")
def run(ctx) -> None:
    """StartUserAccessTasks works on a live app bundle and, once that bundle is deleted, refuses
    the same request as ResourceNotFoundException with the 'Fabric has been disabled' message,
    while GetAppBundle reports the bundle as not found."""
    af = ctx.client("appfabric", region=_REGION)
    bundle = af.create_app_bundle(
        clientToken=str(uuid.uuid4()), tags=[{"key": "sim2real", "value": CHECK}]
    )["appBundle"]["arn"]
    ctx.on_cleanup(lambda b=bundle: _unbundle(af, b))
    email = f"{ctx.unique_name('sim2real-user-')}@example.com"

    live = af.start_user_access_tasks(appBundleIdentifier=bundle, email=email)
    assert live["ResponseMetadata"]["HTTPStatusCode"] == 201, (
        f"the live bundle answered HTTP {live['ResponseMetadata']['HTTPStatusCode']}"
    )
    assert live["userAccessTasksList"] == [], f"unexpected tasks: {live['userAccessTasksList']!r}"

    af.delete_app_bundle(appBundleIdentifier=bundle)
    not_found = ("ResourceNotFoundException", "The app bundle ID was not found.")
    read = _code_and_message(lambda: af.get_app_bundle(appBundleIdentifier=bundle))
    assert read == not_found, f"GetAppBundle on the deleted bundle answered {read!r}"

    got = _code_and_message(lambda: af.start_user_access_tasks(appBundleIdentifier=bundle, email=email))
    expected = ("ResourceNotFoundException", "Fabric has been disabled by your IT Admin.")
    assert got == expected, f"StartUserAccessTasks on the deleted bundle answered {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

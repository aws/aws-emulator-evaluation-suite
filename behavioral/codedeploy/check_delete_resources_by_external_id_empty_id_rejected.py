"""delete-resources-by-external-id-empty-id-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-resources-by-external-id-empty-id-rejected'
GROUP = 'validation'
SERVICES = ['codedeploy']

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_REQUIRED = ("ExternalIdRequiredException", "External Id is required.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteResourcesByExternalId refuses an empty or absent externalId as required, while a
    one-character id is accepted, and an application in the account is untouched by either.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_DeleteResourcesByExternalId.html
    """
    cd = ctx.client("codedeploy")
    app = ctx.unique_name("sim2real-behav-cdreq-app-")

    app_id = cd.create_application(
        applicationName=app, computePlatform="Lambda",
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )["applicationId"]
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))
    assert _UUID.match(app_id), f"applicationId is not a UUID: {app_id!r}"

    control = cd.delete_resources_by_external_id(externalId="z")
    members = sorted(k for k in control if k != "ResponseMetadata")
    assert control["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"a one-character externalId answered HTTP {control['ResponseMetadata']['HTTPStatusCode']}"
    )
    assert members == [], f"the accepted call returned output members {members!r}"

    got = _refusal(lambda: cd.delete_resources_by_external_id(externalId=""))
    assert got == _REQUIRED, f"an empty externalId was refused with {got!r}, expected {_REQUIRED!r}"
    got = _refusal(lambda: cd.delete_resources_by_external_id())
    assert got == _REQUIRED, f"an absent externalId was refused with {got!r}, expected {_REQUIRED!r}"

    info = cd.get_application(applicationName=app)["application"]
    assert info["applicationId"] == app_id, "the application read back under a different id"
    assert info["computePlatform"] == "Lambda", (
        f"computePlatform read back as {info.get('computePlatform')!r}, expected 'Lambda'"
    )

    cd.delete_application(applicationName=app)
    code, message = _refusal(lambda: cd.get_application(applicationName=app))
    got = (code, message.replace(app, "<name>"))
    assert got == ("ApplicationDoesNotExistException", "No application found for name: <name>"), (
        f"reading the deleted application gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

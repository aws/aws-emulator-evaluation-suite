"""create-app-instance-name-over-256-chars-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-app-instance-name-over-256-chars-rejected"
GROUP = "request-validation"
SERVICES = ["chime-sdk-identity"]

# The Chime SDK identity API is served only from a few Regions, us-east-1 among them; the
# Region the check runs in has no endpoint for it.
_SERVICE_REGION = "us-east-1"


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _listed(chime, deadline: float) -> list[dict]:
    """Every AppInstance summary the account lists, paging until the token runs out."""
    found: list[dict] = []
    token = None
    while True:
        page = chime.list_app_instances(MaxResults=50, **({"NextToken": token} if token else {}))
        found.extend(page["AppInstances"])
        token = page.get("NextToken")
        if not token:
            return found
        if time.monotonic() > deadline:
            raise AssertionError("ListAppInstances was still paging when the check ran out of time")


def _delete_named(chime, name: str, deadline: float) -> None:
    """Delete the AppInstance listed under ``name``, if a request expected to fail made one."""
    for summary in _listed(chime, deadline):
        if summary.get("Name") == name:
            chime.delete_app_instance(AppInstanceArn=summary["AppInstanceArn"])


def _listed_until(chime, name: str, deadline: float) -> set[str]:
    """Names listed once ``name`` shows up; listing can trail the create."""
    while True:
        names = {a.get("Name", "") for a in _listed(chime, deadline)}
        if name in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError("the AppInstance created with a 256-character Name never listed")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateAppInstance stores a Name of exactly 256 characters verbatim and refuses 257 with
    ValidationException, creating no AppInstance for the refused request.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_CreateAppInstance.html
    """
    chime = ctx.client("chime-sdk-identity", region=_SERVICE_REGION)
    left = ctx.time_left()
    left = 240.0 if left is None else left
    deadline = time.monotonic() + max(30.0, left - 60.0)

    stem = ctx.unique_name("sim2real-ainame-")
    at_limit = (stem + "a" * 256)[:256]
    over_limit = (stem + "b" * 257)[:257]

    created = chime.create_app_instance(
        Name=at_limit,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn = created["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: chime.delete_app_instance(AppInstanceArn=a),
                             "NotFoundException"))
    assert arn.startswith(f"arn:aws:chime:{_SERVICE_REGION}:{ctx.account}:app-instance/"), (
        f"CreateAppInstance returned an ARN of an unexpected shape: {arn!r}"
    )

    stored = chime.describe_app_instance(AppInstanceArn=arn)["AppInstance"]
    assert stored["Name"] == at_limit, (
        f"a 256-character Name was stored as {len(stored['Name'])} characters, not verbatim"
    )

    ctx.on_cleanup(lambda n=over_limit: _delete_named(chime, n, time.monotonic() + 60.0))
    code, message = _refusal(lambda: chime.create_app_instance(
        Name=over_limit,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value at 'name' failed to satisfy constraint: "
        "Member must have length less than or equal to 256",
    ), f"a 257-character Name was refused with {code!r}: {message!r}"

    listed = _listed_until(chime, at_limit, deadline)
    assert over_limit not in listed, "the refused 257-character Name was listed as an AppInstance"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

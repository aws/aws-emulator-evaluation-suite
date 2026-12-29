"""update-application-after-delete-rejected-and-unlisted."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-application-after-delete-rejected-and-unlisted"
GROUP = "applications"
SERVICES = ["appintegrations"]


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
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _listed_ids(client, ctx) -> set:
    """Every application Id ListApplications returns, following NextToken to the end."""
    ids: set = set()
    token = None
    while True:
        left = ctx.time_left()
        if left is not None and left < 30:
            raise AssertionError(f"ran out of time paging ListApplications; {len(ids)} read")
        page = client.list_applications(**({"NextToken": token} if token else {}))
        ids.update(s["Id"] for s in page.get("Applications", []))
        token = page.get("NextToken")
        if not token:
            return ids


def _gone(client, arn: str) -> bool:
    """Whether GetApplication answers not found for ``arn``."""
    try:
        client.get_application(Arn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _wait_until(ctx, condition, failure: str) -> None:
    """Read ``condition()`` until true, every 2 s for at most 60 s; a change may land late."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 90)))
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError(failure)
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateApplication changes a live application; once it is deleted the same update is
    refused as not found, the read stays not found and ListApplications drops it.

    Reference: https://docs.aws.amazon.com/appintegrations/latest/APIReference/API_UpdateApplication.html
    """
    ai = ctx.client("appintegrations")
    name = ctx.unique_name("sim2real-behav-aint-upd-")
    namespace = ctx.unique_name("sim2real-uns-")

    created = ai.create_application(
        Name=name,
        Namespace=namespace,
        ApplicationSourceConfig={"ExternalUrlConfig": {"AccessUrl": "https://example.com/upd"}},
        Tags={"sim2real": CHECK},
    )
    arn = created["Arn"]
    ctx.on_cleanup(
        _teardown(lambda a=arn: ai.delete_application(Arn=a), "ResourceNotFoundException")
    )
    app_id = created["Id"]
    assert re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}", app_id), (
        f"CreateApplication Id {app_id!r} is not a lowercase UUID"
    )
    expected_arn = (
        rf"arn:[^:]+:app-integrations:{re.escape(ctx.region)}:{ctx.account}:application/{app_id}"
    )
    assert re.fullmatch(expected_arn, arn), f"CreateApplication Arn {arn!r} is not {expected_arn}"

    ai.update_application(Arn=arn, Description="first revision")
    live = ai.get_application(Arn=arn)
    assert live.get("Description") == "first revision", (
        f"the live update was not stored: Description {live.get('Description')!r}"
    )
    _wait_until(
        ctx, lambda: app_id in _listed_ids(ai, ctx), f"the live application {name!r} is not listed"
    )

    ai.delete_application(Arn=arn)
    _wait_until(ctx, lambda: _gone(ai, arn), f"the deleted application {name!r} still reads")

    code, message = _refusal(
        lambda: ai.update_application(Arn=arn, Description="second revision")
    )
    assert code == "ResourceNotFoundException", (
        f"updating the deleted application gave {code!r} ({message!r})"
    )
    assert message == f"Could not find Application with identifier: {arn}.", (
        f"unexpected not-found message {message!r}"
    )

    code, message = _refusal(lambda: ai.get_application(Arn=arn))
    assert code == "ResourceNotFoundException", (
        f"reading the deleted application after the refused update gave {code!r} ({message!r})"
    )

    _wait_until(
        ctx,
        lambda: app_id not in _listed_ids(ai, ctx),
        f"the deleted application {name!r} is still listed",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

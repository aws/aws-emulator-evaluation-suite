"""draft-template-empty-body-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "draft-template-empty-body-rejected"
GROUP = "app-templates"
SERVICES = ["resiliencehub"]

_BUSY = "AppVersionModel is currently being modified"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {str(got)[:300]!r}")


def _while_unlocked(fn, attempts: int = 10):
    """Call ``fn``, waiting out the draft lock an earlier mutation of this app still holds."""
    pause = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            locked = err.get("Code") == "ConflictException" and _BUSY in err.get("Message", "")
            if not locked or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _template_excluding(excluded_id: str) -> str:
    """A draft template with no resources excluding one logical resource of a named stack."""
    return json.dumps({
        "resources": [],
        "appComponents": [],
        "excludedResources": {"logicalResourceIds": [
            {"identifier": excluded_id, "logicalStackName": f"{excluded_id}-stack"}]},
        "version": 2.0,
    })


def _excluded_ids(rh, app_arn: str) -> list:
    """The logical identifiers the stored draft template excludes."""
    body = rh.describe_app_version_template(appArn=app_arn, appVersion="draft")["appTemplateBody"]
    excluded = json.loads(body).get("excludedResources", {}).get("logicalResourceIds", [])
    return [e.get("identifier") for e in excluded]


def _poll_excluded(ctx, rh, app_arn: str, want: list, budget_s: float = 60.0) -> list:
    """Re-read the draft's excluded identifiers until they equal ``want`` or the budget runs out."""
    left = ctx.time_left()
    left = budget_s if left is None else max(5.0, min(budget_s, left - 30.0))
    deadline = time.monotonic() + left
    while True:
        got = _excluded_ids(rh, app_arn)
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"the draft excludes {got!r} after {left:.0f}s, expected {want!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An empty draft app template body is refused with ValidationException by the body pattern
    and leaves the stored draft as it was; a one-line template is stored and read back.

    Reference: https://docs.aws.amazon.com/resilience-hub/latest/APIReference/API_PutDraftAppVersionTemplate.html
    """
    rh = ctx.client("resiliencehub")

    app_name = ctx.unique_name("sim2real-behav-rh-tbody-")
    app_arn = rh.create_app(name=app_name, tags={"sim2real": CHECK})["app"]["appArn"]
    ctx.on_cleanup(_teardown(lambda a=app_arn: rh.delete_app(appArn=a, forceDelete=True),
                             "ResourceNotFoundException"))
    assert app_arn.startswith(f"arn:aws:resiliencehub:{ctx.region}:{ctx.account}:app/"), (
        f"CreateApp returned appArn {app_arn!r}, not an app ARN in this account and region")

    kept_id = ctx.unique_name("sim2real-kept-")
    put = _while_unlocked(lambda: rh.put_draft_app_version_template(
        appArn=app_arn, appTemplateBody=_template_excluding(kept_id)))
    assert put.get("appArn") == app_arn and put.get("appVersion") == "draft", (
        f"the template put answered appArn/appVersion {put.get('appArn')!r}/"
        f"{put.get('appVersion')!r}, expected this app's draft")
    stored = _poll_excluded(ctx, rh, app_arn, [kept_id])
    assert stored == [kept_id], (
        f"after the template put the draft excludes {stored!r}, expected [{kept_id!r}]")

    code, msg = _refusal(lambda: rh.put_draft_app_version_template(
        appArn=app_arn, appTemplateBody=""))
    expected_empty = ('[ECMA 262 regex "^[\\w\\s:,-\\.\'\\/{}\\[\\]:"\\\\]+$" '
                      'does not match input string ""]')
    assert (code, msg) == ("ValidationException", expected_empty), (
        f"an empty template was refused with ({code!r}, {msg!r}), expected "
        f"('ValidationException', {expected_empty!r})")
    after_empty = _excluded_ids(rh, app_arn)
    assert after_empty == [kept_id], (
        f"after the refused empty put the draft excludes {after_empty!r}, expected it unchanged "
        f"at [{kept_id!r}]")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

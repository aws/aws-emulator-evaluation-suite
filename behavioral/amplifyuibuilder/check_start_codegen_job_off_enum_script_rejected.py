"""start-codegen-job-off-enum-script-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-codegen-job-off-enum-script-rejected"
GROUP = "validation"
SERVICES = ["amplifyuibuilder", "amplify"]

_STAGE = "preview"
_PATH = "codegenJobToCreate.renderConfig.react.script"
_ALLOWED = ("jsx", "tsx", "js")
_APP_ID = re.compile(r"d[a-z0-9]{1,19}")
_JOB_ID = re.compile(r"[a-z]+-[A-Za-z0-9]+")


def _render(script: str) -> dict:
    return {"react": {"module": "es2020", "target": "es2020", "script": script}}


def _compact(value) -> str:
    return json.dumps(value, separators=(",", ":"))


def _expected_issue(bad: str) -> str:
    """The field message AWS builds for a script outside every enum branch of the union."""
    branches = [
        {_PATH: {"message": f"should be one of the following; ['{name}']", "value": bad}}
        for name in _ALLOWED
    ]
    union = "Could not match the union against any of the items. Issues: " + _compact(branches)
    return "Could not match the intersection against every type. Issues: " + _compact(
        [{_PATH: {"message": union, "value": bad}}]
    )


def _refused(uib, call) -> tuple[int, str, str, dict]:
    """``(status, code, message, parsed body)`` of a refused StartCodegenJob; acceptance raises."""
    event = "after-call.amplifyuibuilder.StartCodegenJob"
    raw: list[bytes] = []

    def capture(http_response, **_):
        raw.append(http_response.content)

    uib.meta.events.register(event, capture)
    try:
        accepted = call()
    except ClientError as exc:
        meta = exc.response["ResponseMetadata"]
        err = exc.response["Error"]
        return meta["HTTPStatusCode"], err.get("Code"), err.get("Message"), json.loads(raw[-1])
    finally:
        uib.meta.events.unregister(event, capture)
    raise AssertionError(f"an off-enum script was accepted as job {accepted['entity'].get('id')!r}")


def _listed(uib, app_id: str) -> list[str]:
    found: list[str] = []
    token = None
    while True:
        args = {"appId": app_id, "environmentName": _STAGE}
        if token:
            args["nextToken"] = token
        page = uib.list_codegen_jobs(**args)
        found.extend(job["id"] for job in page["entities"])
        token = page.get("nextToken")
        if not token:
            return found


def _until_listed(uib, app_id: str, job_id: str, budget_s: float = 60.0) -> list[str]:
    """Poll ListCodegenJobs until the started job shows up; listing may trail the start."""
    stop = time.monotonic() + budget_s
    while True:
        found = _listed(uib, app_id)
        if job_id in found:
            return found
        if time.monotonic() > stop:
            raise AssertionError(f"started job absent from {len(found)} listed job(s) after {budget_s}s")
        time.sleep(2)


def _settle(uib, app_id: str, job_id: str, budget_s: float = 150.0) -> None:
    """Hold the app until its job has left in_progress."""
    stop = time.monotonic() + budget_s
    while uib.get_codegen_job(appId=app_id, environmentName=_STAGE, id=job_id)["job"]["status"] == "in_progress":
        if time.monotonic() > stop:
            raise AssertionError(f"codegen job still in_progress after {budget_s}s")
        time.sleep(2)


def _frozen(uib, app_id: str, reads: int = 4, gap_s: float = 3.0) -> list[str]:
    """The app's job listing once several consecutive reads agree; a change between reads fails."""
    first = sorted(_listed(uib, app_id))
    for _ in range(reads - 1):
        time.sleep(gap_s)
        again = sorted(_listed(uib, app_id))
        assert again == first, f"job listing changed between reads: {len(first)} then {len(again)} job(s)"
    return first


def _drop_app(amp, app_id: str) -> None:
    try:
        amp.delete_app(appId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A React script outside jsx/tsx/js is refused with an untyped 400 naming the path, the value
    and each allowed script, and starts no job; the same request with script jsx starts the only job
    the app lists once that job has finished.
    """
    amp = ctx.client("amplify")
    uib = ctx.client("amplifyuibuilder")
    app_id = amp.create_app(
        name=ctx.unique_name("sim2real-uib-script-"),
        description="render config validation",
        tags={"sim2real": CHECK},
    )["app"]["appId"]
    ctx.on_cleanup(lambda: _drop_app(amp, app_id))
    assert isinstance(app_id, str) and _APP_ID.fullmatch(app_id), f"appId of {len(str(app_id))} chars off d[a-z0-9]+"

    bad = "py"
    payload = {"renderConfig": _render(bad)}
    status, code, message, body = _refused(
        uib,
        lambda: uib.start_codegen_job(appId=app_id, environmentName=_STAGE, codegenJobToCreate=payload),
    )
    assert (status, code, message) == (400, "400", ""), (
        f"refusal carried status {status!r}, code {code!r}, message {message!r}; "
        "expected 400 with code '400' and an empty message"
    )
    errors = body.get("errors")
    assert isinstance(errors, dict), f"refusal body carries no errors object: {body!r}"
    assert errors.get("message") == "One or more request parameters were not valid", (
        f"errors.message was {errors.get('message')!r}"
    )
    fields = errors.get("fields")
    assert isinstance(fields, dict) and set(fields) == {"codegenJobToCreate"}, (
        f"refusal named fields {fields!r}"
    )
    entry = fields["codegenJobToCreate"]
    assert entry.get("message") == _expected_issue(bad), f"field message was {entry.get('message')!r}"
    assert entry.get("value") == payload, f"refused payload echoed as {entry.get('value')!r}"

    after_refusal = _listed(uib, app_id)
    assert after_refusal == [], f"the refused request left {len(after_refusal)} job(s) listed"

    job = uib.start_codegen_job(
        appId=app_id, environmentName=_STAGE, codegenJobToCreate={"renderConfig": _render("jsx")}
    )["entity"]
    job_id = job["id"]
    ctx.on_cleanup(lambda jid=job_id: _settle(uib, app_id, jid))
    assert isinstance(job_id, str) and _JOB_ID.fullmatch(job_id), f"job id of {len(str(job_id))} chars off <letters>-<alphanumerics>"
    assert job.get("appId") == app_id, "started job names another app"

    _until_listed(uib, app_id, job_id)
    _settle(uib, app_id, job_id)
    listed = _frozen(uib, app_id)
    assert listed == [job_id], f"{len(listed)} job(s) listed, the started one among them: {job_id in listed}"
    stored = uib.get_codegen_job(appId=app_id, environmentName=_STAGE, id=job_id)["job"]
    assert stored["renderConfig"] == _render("jsx"), f"stored renderConfig was {stored['renderConfig']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

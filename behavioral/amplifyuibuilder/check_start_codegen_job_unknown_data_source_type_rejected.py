"""start-codegen-job-unknown-data-source-type-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-codegen-job-unknown-data-source-type-rejected"
GROUP = "validation"
SERVICES = ["amplifyuibuilder", "amplify"]

_ENV = "codegen"
_RENDER = {"react": {"module": "esnext", "target": "es2020", "script": "tsx"}}
_FIELD = {
    "dataType": "ID",
    "dataTypeValue": "ID",
    "required": True,
    "readOnly": False,
    "isArray": False,
}


def _schema(source_type: str) -> dict:
    return {
        "dataSourceType": source_type,
        "models": {"Note": {"fields": {"id": _FIELD}, "primaryKeys": ["id"]}},
        "enums": {},
        "nonModels": {},
    }


def _refusal(client, fn):
    """``(status, code, message, body)`` of a refused call; a success raises."""
    bodies: list[bytes] = []

    def keep(http_response, **_):
        bodies.append(http_response.content)

    client.meta.events.register("after-call.amplifyuibuilder.StartCodegenJob", keep)
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return status, err.get("Code"), err.get("Message"), json.loads(bodies[-1])
    finally:
        client.meta.events.unregister("after-call.amplifyuibuilder.StartCodegenJob", keep)
    raise AssertionError(f"StartCodegenJob accepted an unknown dataSourceType: {result!r}")


def _job_ids(uib, app_id: str) -> set[str]:
    ids: set[str] = set()
    kwargs = {"appId": app_id, "environmentName": _ENV}
    while True:
        page = uib.list_codegen_jobs(**kwargs)
        ids.update(e["id"] for e in page["entities"])
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


def _listed_with(uib, app_id: str, job_id: str, budget_s: float = 60.0) -> set[str]:
    """Job ids of the environment once the started job appears in them."""
    deadline = time.monotonic() + budget_s
    while True:
        ids = _job_ids(uib, app_id)
        if job_id in ids:
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(f"started job not listed after {budget_s}s; {len(ids)} job(s) listed")
        time.sleep(2)


def _await_job_done(uib, app_id: str, job_id: str, budget_s: float = 150.0) -> None:
    """Wait for a codegen job to leave in_progress before its app is deleted."""
    deadline = time.monotonic() + budget_s
    while True:
        job = uib.get_codegen_job(appId=app_id, environmentName=_ENV, id=job_id)["job"]
        if job["status"] != "in_progress":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"codegen job still in_progress after {budget_s}s")
        time.sleep(2)


def _delete_app(amp, app_id: str) -> None:
    try:
        amp.delete_app(appId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A dataSourceType outside its enum is refused with HTTP 400 naming the field and allowed value,
    and no codegen job is created; the same request with DataStore starts a listed job.
    """
    amp = ctx.client("amplify")
    uib = ctx.client("amplifyuibuilder")
    app_id = amp.create_app(
        name=ctx.unique_name("sim2real-uib-codegen-"),
        description="sim2real codegen validation",
        tags={"sim2real": CHECK},
    )["app"]["appId"]
    ctx.on_cleanup(lambda: _delete_app(amp, app_id))

    sent = {"renderConfig": _RENDER, "genericDataSchema": _schema("Relational")}
    status, code, message, body = _refusal(
        uib,
        lambda: uib.start_codegen_job(
            appId=app_id, environmentName=_ENV, codegenJobToCreate=sent
        ),
    )
    assert (status, code, message) == (400, "400", ""), (
        f"refusal was status {status!r}, code {code!r}, message {message!r}; "
        "expected an untyped 400 with an empty message"
    )
    errors = body.get("errors")
    assert isinstance(errors, dict), f"refusal body has no errors object: {body!r}"
    assert errors.get("message") == "One or more request parameters were not valid", (
        f"top-level message was {errors.get('message')!r}"
    )
    assert "fields" in errors, f"refusal body names no fields: {errors!r}"
    fields = errors["fields"]
    assert set(fields) == {"codegenJobToCreate"}, f"refused fields were {sorted(fields)!r}"
    issue = [
        {
            "codegenJobToCreate.genericDataSchema.dataSourceType": {
                "message": "should be one of the following; ['DataStore']",
                "value": "Relational",
            }
        }
    ]
    expected_msg = (
        "Could not match the intersection against every type. Issues: "
        + json.dumps(issue, separators=(",", ":"))
    )
    assert fields["codegenJobToCreate"].get("message") == expected_msg, (
        f"field message was {fields['codegenJobToCreate'].get('message')!r}"
    )
    assert fields["codegenJobToCreate"].get("value") == sent, (
        f"refused value echoed as {fields['codegenJobToCreate'].get('value')!r}"
    )

    before = _job_ids(uib, app_id)
    assert before == set(), f"the refused request left codegen job(s) {len(before)} behind"

    started = uib.start_codegen_job(
        appId=app_id,
        environmentName=_ENV,
        codegenJobToCreate={"renderConfig": _RENDER, "genericDataSchema": _schema("DataStore")},
    )["entity"]
    job_id = started["id"]
    ctx.on_cleanup(lambda jid=job_id: _await_job_done(uib, app_id, jid))
    assert started["genericDataSchema"]["dataSourceType"] == "DataStore", (
        f"accepted job echoed dataSourceType {started['genericDataSchema']['dataSourceType']!r}"
    )

    listed = _listed_with(uib, app_id, job_id)
    assert listed == {job_id}, (
        f"ListCodegenJobs returned {len(listed)} job(s), the started job present: {job_id in listed}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""update-form-reused-client-token-applies-each-body."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-form-reused-client-token-applies-each-body"
GROUP = "idempotency"
SERVICES = ["amplifyuibuilder"]

_ENV = "tokenenv"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _field(label: str) -> dict:
    return {"entry": {"label": label, "inputType": {"type": "TextField"}}}


def _until(read, done, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until ``done`` holds of it; a read after a write may lag."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s} s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating UpdateForm with one client token and the same body returns the same form and
    leaves one form; the same token with a new body is applied, not answered from the first call.
    """
    amplify = ctx.client("amplify")
    app_id = amplify.create_app(
        name=ctx.unique_name("sim2real-uibtok-"), tags={"sim2real": CHECK}
    )["app"]["appId"]
    ctx.on_cleanup(
        _teardown(lambda a=app_id: amplify.delete_app(appId=a), "NotFoundException")
    )
    assert re.fullmatch(r"d[a-z0-9]{1,19}", app_id), (
        f"CreateApp appId {app_id!r} is not 'd' then lowercase alphanumerics, at most 20"
    )
    uib = ctx.client("amplifyuibuilder")
    name = re.sub(r"[^A-Za-z0-9]", "", ctx.unique_name("Up"))

    form_id = uib.create_form(
        appId=app_id,
        environmentName=_ENV,
        formToCreate={
            "name": name,
            "dataType": {"dataSourceType": "Custom", "dataTypeName": "Entry"},
            "formActionType": "update",
            "fields": _field("Original"),
            "style": {},
            "sectionalElements": {},
            "schemaVersion": "1.0",
            "tags": {"sim2real": CHECK},
        },
    )["entity"]["id"]
    ctx.on_cleanup(
        _teardown(
            lambda f=form_id: uib.delete_form(appId=app_id, environmentName=_ENV, id=f), "404"
        )
    )
    assert re.fullmatch(r"f-[A-Za-z0-9]{18}", form_id), (
        f"CreateForm id of length {len(form_id)} is not 'f-' and 18 letters or digits"
    )

    token = str(uuid.uuid4())
    body = {"name": name, "fields": _field("Revised")}
    first = uib.update_form(
        appId=app_id, environmentName=_ENV, id=form_id, clientToken=token, updatedForm=body
    )["entity"]
    assert first["fields"] == _field("Revised"), f"first UpdateForm fields: {first['fields']!r}"
    second = uib.update_form(
        appId=app_id, environmentName=_ENV, id=form_id, clientToken=token, updatedForm=body
    )["entity"]
    assert second == first, f"repeated UpdateForm returned {second!r}, first returned {first!r}"

    stored = _until(
        lambda: uib.get_form(appId=app_id, environmentName=_ENV, id=form_id)["form"],
        lambda f: f["fields"] == _field("Revised"),
        "GetForm after the repeated update",
    )
    assert stored["id"] == form_id, f"GetForm returned id of length {len(stored['id'])}"
    assert stored["name"] == name, f"GetForm name {stored['name']!r}, expected {name!r}"
    assert stored["fields"] == _field("Revised"), f"GetForm fields: {stored['fields']!r}"
    listed = _until(
        lambda: [e["id"] for e in uib.list_forms(appId=app_id, environmentName=_ENV)["entities"]],
        lambda ids: form_id in ids,
        "ListForms after the create",
    )
    assert listed == [form_id], f"expected the one form listed, got {len(listed)} entries"

    third = uib.update_form(
        appId=app_id,
        environmentName=_ENV,
        id=form_id,
        clientToken=token,
        updatedForm={"name": name, "fields": _field("Final")},
    )["entity"]
    assert third["fields"] == _field("Final"), (
        f"UpdateForm with the reused token and a new body returned fields {third['fields']!r}"
    )
    after = _until(
        lambda: uib.get_form(appId=app_id, environmentName=_ENV, id=form_id)["form"],
        lambda f: f["fields"] == _field("Final"),
        "GetForm after the new body",
    )
    assert after["fields"] == _field("Final"), (
        f"GetForm after the new body under the reused token: {after['fields']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

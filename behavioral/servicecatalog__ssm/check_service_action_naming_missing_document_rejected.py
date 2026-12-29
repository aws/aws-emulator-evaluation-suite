"""service-action-naming-missing-document-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-action-naming-missing-document-rejected"
GROUP = "self-service-actions"
SERVICES = ["servicecatalog", "ssm"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]

# A runbook that only pauses: creating an action for it starts nothing.
_RUNBOOK = {
    "schemaVersion": "0.3",
    "description": "Pause for a second.",
    "mainSteps": [{"name": "Idle", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
}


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


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _actions_named(sc, name: str) -> list:
    """Ids of every service action called ``name``, read across all ListServiceActions pages."""
    found = []
    for page in sc.get_paginator("list_service_actions").paginate():
        found += [a["Id"] for a in page.get("ServiceActionSummaries", []) if a["Name"] == name]
    return found


def _action_id(value) -> str:
    """``value`` once it has a service action id's form: ``act-`` and 13 lowercase alphanumerics."""
    assert isinstance(value, str) and re.fullmatch(r"act-[a-z0-9]{13}", value), (
        f"the service action id is not an act- id: length {len(value) if isinstance(value, str) else 0}")
    return value


def _until(read, done, budget_s: float, what: str):
    """Read every 2 s until ``done(value)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s:.0f}s: {value!r}")
        time.sleep(2)


def _purge_named(sc, name: str):
    """A cleanup deleting any action called ``name``, so an unexpected acceptance cannot leak."""

    def purge() -> None:
        for action_id in _actions_named(sc, name):
            _teardown(lambda i=action_id: sc.delete_service_action(Id=i),
                      "ResourceNotFoundException")()

    return purge


def _runbook(ctx, ssm, name: str) -> None:
    """Create the pausing Automation document ``name`` and register its delete."""
    ssm.create_document(Name=name, DocumentType="Automation", DocumentFormat="JSON",
                        Content=json.dumps(_RUNBOOK), Tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=name), "InvalidDocument"))


def _define(sc, action: str, document: str):
    """CreateServiceAction for ``document`` version 1 under the name ``action``."""
    return sc.create_service_action(
        Name=action, DefinitionType="SSM_AUTOMATION", IdempotencyToken=uuid.uuid4().hex,
        Definition={"Name": document, "Version": "1"},
        Description="sim2real self-service action")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateServiceAction refuses a definition naming an Automation document Systems Manager does
    not hold with InvalidParametersException and creates no action; once the document exists the
    identical request succeeds and the action lists with its definition.

    Reference: https://docs.aws.amazon.com/servicecatalog/latest/APIReference/API_CreateServiceAction.html
    """
    sc, ssm = ctx.client("servicecatalog"), ctx.client("ssm")

    # Control: an action for a document of the check's own is created and lists.
    present = ctx.unique_name("sim2real-xsvc-scdoc-a-")
    _runbook(ctx, ssm, present)
    control_name = ctx.unique_name("sim2real-xsvc-scdoc-ctl-")
    control = _define(sc, control_name, present)["ServiceActionDetail"]["ServiceActionSummary"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_service_action(Id=control["Id"]),
                             "ResourceNotFoundException"))
    _action_id(control["Id"])
    assert control["Name"] == control_name, "the control action came back under another name"

    # The one break: the document the definition names does not exist yet.
    absent = ctx.unique_name("sim2real-xsvc-scdoc-b-")
    action_name = ctx.unique_name("sim2real-xsvc-scdoc-act-")
    ctx.on_cleanup(_purge_named(sc, action_name))
    got = _refusal(lambda: _define(sc, action_name, absent))
    want = ("InvalidParametersException", f"Document with name {absent} does not exist.")
    assert got == want, f"an action for a missing document answered {got!r}, want {want!r}"
    # The listing settles on the control action; by then the refused name must still be absent.
    _until(lambda: _actions_named(sc, control_name), lambda ids: ids == [control["Id"]], 90.0,
           "the control action in ListServiceActions")
    assert _actions_named(sc, action_name) == [], "the refused action is listed anyway"

    # Restore: with the document in place, the identical request is accepted.
    _runbook(ctx, ssm, absent)
    made = _define(sc, action_name, absent)["ServiceActionDetail"]["ServiceActionSummary"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_service_action(Id=made["Id"]),
                             "ResourceNotFoundException"))
    accepted = _action_id(made["Id"])
    assert accepted != control["Id"], "the accepted action reuses the control action's id"
    _until(lambda: _actions_named(sc, action_name), lambda ids: ids == [accepted], 90.0,
           "the accepted action in ListServiceActions")
    # Read back, the action holds the definition the request gave it.
    stored = sc.describe_service_action(Id=accepted)["ServiceActionDetail"]
    summary, definition = stored["ServiceActionSummary"], stored["Definition"]
    assert (summary["Id"], summary["Name"], summary["DefinitionType"]) == (
        accepted, action_name, "SSM_AUTOMATION"), (
        f"DescribeServiceAction returned type {summary.get('DefinitionType')!r} under the "
        f"accepted id and name: {(summary.get('Id') == accepted, summary.get('Name') == action_name)!r}")
    assert (definition.get("Name"), definition.get("Version")) == (absent, "1"), (
        f"the stored definition names the document: {definition.get('Name') == absent!r}, "
        f"version {definition.get('Version')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

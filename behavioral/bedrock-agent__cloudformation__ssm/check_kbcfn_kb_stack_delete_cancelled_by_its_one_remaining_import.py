"""kbcfn-kb-stack-delete-cancelled-by-its-one-remaining-import."""

from __future__ import annotations

import json
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kbcfn-kb-stack-delete-cancelled-by-its-one-remaining-import"
GROUP = "deploy-cross-stack-exports"
SERVICES = ["bedrock-agent", "cloudformation", "ssm"]

_HERE = Path(__file__).parent
KB_TEMPLATE = _HERE / "deployments" / "kbcfn-kb-stack" / "template.json"
AGENT_TEMPLATE = _HERE / "deployments" / "kbcfn-agent-stack" / "template.json"
AGENT_NOIMPORTS_TEMPLATE = _HERE / "deployments" / "kbcfn-agent-stack" / "template-noimports.json"

TITAN_V2 = "amazon.titan-embed-text-v2:0"
#: The two OutputKeys the KB stack exports as <stack>-<key>.
KB_OUTPUT_KEYS = ("EscalationWriteupsKBKnowledgeBaseId", "MetadataKBKnowledgeBaseId")
_KEPT = "MetadataKBKnowledgeBaseId"
_DROPPED = "EscalationWriteupsKBKnowledgeBaseId"


def _one_import_template() -> str:
    """The agent template with only the metadata KB import left in its parameter value."""
    doc = json.loads(AGENT_TEMPLATE.read_text())
    doc["Resources"]["AgentConfigParam"]["Properties"]["Value"] = {"Fn::Join": ["", [
        "{\"knowledgeBases\":[{\"knowledgeBaseId\":\"",
        {"Fn::ImportValue": {"Fn::Sub": "${KbStackName}-" + _KEPT}},
        "\",\"description\":\"metadata\"}]}",
    ]]}
    return json.dumps(doc)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With the agent stack trimmed to import one of the two KB ids, ListImports releases the other
    export, yet deleting the KB stack is still cancelled, naming the one export still in use, with
    both knowledge bases kept; once that last import is dropped the same delete succeeds.
    """
    tok = ctx.unique_name("sim2real-kbcfn-")
    kb = _kb_estate(ctx, tok)
    agent = _agent_estate(ctx, kb["stack"], tok)
    cfn = ctx.client("cloudformation")
    kept, dropped = f"{kb['stack']}-{_KEPT}", f"{kb['stack']}-{_DROPPED}"

    status = _update(ctx, agent["stack"], AGENT_TEMPLATE, {"KbStackName": kb["stack"]},
                     body=_one_import_template())
    assert status == "UPDATE_COMPLETE", f"trimming the agent stack to one import ended {status!r}"
    assert _imports(ctx, kept) == [agent["stack"]], (
        f"ListImports({kept}) must still name the agent stack, got {_imports(ctx, kept)!r}"
    )
    got = _err(lambda: cfn.list_imports(ExportName=dropped))
    assert got == ("ValidationError", f"Export '{dropped}' is not imported by any stack."), (
        f"ListImports on the released export must be refused as not imported, got {got!r}"
    )

    cfn.delete_stack(StackName=kb["stack"])
    status, _reasons = _poll(
        lambda: (_stack_status(ctx, kb["stack"]), _stack_reasons(ctx, kb["stack"])),
        lambda r: not r[0].endswith("IN_PROGRESS") and (
            r[0] != "CREATE_COMPLETE" or any(x.startswith("Delete canceled") for x in r[1])),
        timeout_s=float(_STACK_DEADLINE_S), interval_s=3.0,
        description="the refused KB stack delete settled")
    assert status == "CREATE_COMPLETE", (
        f"a delete cancelled by an import must restore CREATE_COMPLETE, got {status!r}"
    )
    cancels = [r for r in _stack_reasons(ctx, kb["stack"]) if r.startswith("Delete canceled")]
    assert cancels == [
        f"Delete canceled. Cannot delete export {kept} as it is in use by {agent['stack']}."
    ], f"the cancellation must name only the export still imported; reasons: {cancels!r}"
    for key in KB_OUTPUT_KEYS:
        got_kb = _kb(ctx, kb["outputs"][key])
        assert got_kb["status"] == "ACTIVE", (
            f"{key} is {got_kb['status']!r} after the cancelled delete; the released KB must not "
            f"be deleted on its own either"
        )
    assert sorted(_exports(ctx, kb["stack"])) == sorted([kept, dropped]), (
        f"both KB exports must survive the cancelled delete, got {sorted(_exports(ctx, kb['stack']))!r}"
    )

    # Restore: drop the last import, and the identical delete goes through.
    status = _update(ctx, agent["stack"], AGENT_NOIMPORTS_TEMPLATE, {"KbStackName": kb["stack"]})
    assert status == "UPDATE_COMPLETE", f"dropping the last import ended {status!r}"
    assert kb["destroy"]() == 0, (
        f"with no import left the KB stack delete still failed: {_stack_reasons(ctx, kb['stack'])[:2]!r}"
    )
    assert _exports(ctx, kb["stack"]) == {}, "the KB exports outlived their stack"


# ===== shared plumbing =====
#: Every stack wait in this file. Under 300 s each, but a KB stack delete sits behind an importer
#: delete, so the teardown budget is declared separately.
_STACK_DEADLINE_S = 420
_DESTROY_DEADLINE_S = 600
_TERMINAL = ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
             "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
             "UPDATE_FAILED", "DELETE_COMPLETE", "DELETE_FAILED", "GONE")


def _poll(probe, predicate, *, timeout_s=240.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _err(fn) -> tuple[str, str]:
    """(code, message) fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _wait_terminal(ctx, stack: str) -> str:
    """Poll for ANY terminal state; the caller asserts which one it expected."""
    return _poll(lambda: _stack_status(ctx, stack),
                 lambda s: s in _TERMINAL and not s.endswith("IN_PROGRESS"),
                 timeout_s=float(_STACK_DEADLINE_S), interval_s=4.0,
                 description=f"stack {stack} reached a terminal state")


def _outputs(ctx, stack: str) -> dict:
    s = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in s.get("Outputs", [])}


def _stack_reasons(ctx, stack: str) -> list[str]:
    """Every stack-level event reason, newest first (paginated: an update adds dozens of events)."""
    out: list[str] = []
    for page in ctx.client("cloudformation").get_paginator("describe_stack_events").paginate(
            StackName=stack):
        for e in page["StackEvents"]:
            if e["LogicalResourceId"] == stack and e.get("ResourceStatusReason"):
                out.append(e["ResourceStatusReason"])
    return out


def _resource_events(ctx, stack: str, logical_id: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for page in ctx.client("cloudformation").get_paginator("describe_stack_events").paginate(
            StackName=stack):
        for e in page["StackEvents"]:
            if e["LogicalResourceId"] == logical_id:
                out.append((e["ResourceStatus"], e.get("ResourceStatusReason") or ""))
    return out


def _exports(ctx, prefix: str) -> dict[str, tuple[str, str]]:
    """{export name: (value, exporting stack id)} for exports under `prefix`, every page."""
    out: dict[str, tuple[str, str]] = {}
    for page in ctx.client("cloudformation").get_paginator("list_exports").paginate():
        for e in page["Exports"]:
            if e["Name"].startswith(prefix):
                out[e["Name"]] = (e["Value"], e["ExportingStackId"])
    return out


def _imports(ctx, export_name: str) -> list[str]:
    out: list[str] = []
    for page in ctx.client("cloudformation").get_paginator("list_imports").paginate(
            ExportName=export_name):
        out.extend(page["Imports"])
    return sorted(out)


def _stack(ctx, *, name: str, template: Path, params: dict[str, str], iam: bool = False) -> dict:
    """Create one stack, registering its delete BEFORE the create (S6); returns name/outputs/destroy.

    The delete is idempotent by STATE, so the graded call and the on_cleanup net share one body.
    Nets registered later pop first, so an importer stack created after its exporter is deleted
    before it — the only order in which the exporter's delete can succeed.
    """
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    state = {"deleted": None}

    def _delete() -> int:
        if state["deleted"] is not None:
            return state["deleted"]
        if _stack_status(ctx, name) == "GONE":
            state["deleted"] = 0
            return 0
        cfn.delete_stack(StackName=name)
        try:
            _poll(lambda: _stack_status(ctx, name), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=float(_DESTROY_DEADLINE_S), interval_s=5.0,
                  description=f"stack {name} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, name) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The teardown: a stack that does not reach DELETE_COMPLETE raises."""
        if _delete() != 0:
            raise AssertionError(f"stack {name} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    kw = {"Capabilities": ["CAPABILITY_IAM"]} if iam else {}
    cfn.create_stack(StackName=name, TemplateBody=template.read_text(),
                     Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()],
                     Tags=[{"Key": "sim2real", "Value": CHECK}], **kw)
    status = _wait_terminal(ctx, name)
    return {"stack": name, "status": status,
            "outputs": _outputs(ctx, name) if status == "CREATE_COMPLETE" else {},
            "destroy": _delete}


def _update(ctx, stack: str, template: Path, params: dict[str, str], *, iam: bool = False,
            body: str | None = None) -> str:
    """update_stack with every parameter named explicitly; returns the terminal status."""
    kw = {"Capabilities": ["CAPABILITY_IAM"]} if iam else {}
    ctx.client("cloudformation").update_stack(
        StackName=stack, TemplateBody=body if body is not None else template.read_text(),
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()], **kw)
    return _wait_terminal(ctx, stack)


def _kb(ctx, kb_id: str) -> dict:
    """get_knowledge_base, retrying only AccessDeniedException for a bounded window.

    A GetKnowledgeBase seconds after a stack-created KB goes ACTIVE can be refused AccessDenied
    while its permissions propagate; every other error is raised unretried.
    """
    deadline = time.monotonic() + 60.0
    while True:
        try:
            return ctx.client("bedrock-agent").get_knowledge_base(
                knowledgeBaseId=kb_id)["knowledgeBase"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or \
                    time.monotonic() > deadline:
                raise
            time.sleep(3)


def _kb_estate(ctx, tok: str, *, generation: str = "g1") -> dict:
    """The carved bedrock-kb stack: one S3 vector bucket, two 1024-d cosine indexes, a KB role,
    two Titan-v2 knowledge bases, and their ids exported as <stack>-<OutputKey>."""
    est = _stack(ctx, name=f"{tok}-bedrock-kb", template=KB_TEMPLATE, iam=True,
                 params={"NamePrefix": tok, "EmbeddingModelId": TITAN_V2, "Generation": generation})
    assert est["status"] == "CREATE_COMPLETE", (
        f"the KB stack {est['stack']} reached {est['status']!r}, not CREATE_COMPLETE; its events: "
        f"{_resource_events(ctx, est['stack'], 'MetadataKB')[:3]!r}"
    )
    return est


def _agent_estate(ctx, kb_stack: str, tok: str, suffix: str = "bedrock-agent") -> dict:
    """The carved bedrock-agent stack: one SSM parameter whose value Fn::Joins both imported KB ids."""
    est = _stack(ctx, name=f"{tok}-{suffix}", template=AGENT_TEMPLATE,
                 params={"KbStackName": kb_stack})
    assert est["status"] == "CREATE_COMPLETE", (
        f"the agent stack {est['stack']} reached {est['status']!r}; reasons: "
        f"{_stack_reasons(ctx, est['stack'])[:3]!r}"
    )
    return est


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

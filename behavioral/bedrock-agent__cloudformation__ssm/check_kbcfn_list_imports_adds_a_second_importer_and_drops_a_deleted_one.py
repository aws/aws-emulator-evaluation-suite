"""kbcfn-list-imports-adds-a-second-importer-and-drops-a-deleted-one."""

from __future__ import annotations

import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kbcfn-list-imports-adds-a-second-importer-and-drops-a-deleted-one"
GROUP = "deploy-cross-stack-exports"
SERVICES = ["bedrock-agent", "cloudformation", "ssm"]

_HERE = Path(__file__).parent
KB_TEMPLATE = _HERE / "deployments" / "kbcfn-kb-stack" / "template.json"
AGENT_TEMPLATE = _HERE / "deployments" / "kbcfn-agent-stack" / "template.json"

TITAN_V2 = "amazon.titan-embed-text-v2:0"
#: The two OutputKeys the KB stack exports as <stack>-<key>.
KB_OUTPUT_KEYS = ("EscalationWriteupsKBKnowledgeBaseId", "MetadataKBKnowledgeBaseId")


def _import_state(ctx, export_name: str):
    """('ok', sorted importers) or ('error', (code, message)) for ListImports of one export."""
    try:
        return "ok", _imports(ctx, export_name)
    except ClientError as exc:
        return "error", (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """ListImports tracks every importer of a KB export: a second agent stack importing both ids is
    listed beside the first, deleting one importer leaves exactly the other, and deleting the last
    makes ListImports refuse the export as not imported, so the dependency answer stays current.
    """
    tok = ctx.unique_name("sim2real-kbcfn-")
    kb = _kb_estate(ctx, tok)
    first = _agent_estate(ctx, kb["stack"], tok, suffix="agent-a")
    second = _agent_estate(ctx, kb["stack"], tok, suffix="agent-b")
    names = [f"{kb['stack']}-{k}" for k in KB_OUTPUT_KEYS]

    for name in names:
        both = _poll(lambda n=name: _import_state(ctx, n),
                     lambda r: r == ("ok", sorted([first["stack"], second["stack"]])),
                     timeout_s=60.0, description=f"ListImports({name}) names both agent stacks")
        assert both == ("ok", sorted([first["stack"], second["stack"]])), (
            f"ListImports({name}) must name both importers, got {both!r}"
        )
        assert _kb(ctx, kb["outputs"][name.rsplit("-", 1)[1]])["status"] == "ACTIVE", (
            f"the exported id behind {name} must resolve to an ACTIVE knowledge base"
        )

    assert first["destroy"]() == 0, "the first agent stack did not delete"
    for name in names:
        one = _poll(lambda n=name: _import_state(ctx, n), lambda r: r != (
                    "ok", sorted([first["stack"], second["stack"]])),
                    timeout_s=60.0, description=f"ListImports({name}) drops the deleted importer")
        assert one == ("ok", [second["stack"]]), (
            f"after the first importer was deleted ListImports({name}) must name only "
            f"{second['stack']!r}, got {one!r}"
        )

    assert second["destroy"]() == 0, "the second agent stack did not delete"
    for name in names:
        none = _poll(lambda n=name: _import_state(ctx, n), lambda r: r[0] == "error",
                     timeout_s=60.0, description=f"ListImports({name}) has no importer left")
        assert none == ("error", ("ValidationError",
                                  f"Export '{name}' is not imported by any stack.")), (
            f"with every importer deleted ListImports({name}) must be refused as not imported, "
            f"got {none!r}"
        )
    assert sorted(_exports(ctx, kb["stack"])) == sorted(names), (
        f"the KB exports must outlive their importers, got {sorted(_exports(ctx, kb['stack']))!r}"
    )


# ===== plumbing (self-contained) =====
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


def _kb_names(ctx, prefix: str) -> dict[str, str]:
    """{name: status} for every knowledge base under `prefix`, every page."""
    out: dict[str, str] = {}
    for page in ctx.client("bedrock-agent").get_paginator("list_knowledge_bases").paginate():
        for k in page["knowledgeBaseSummaries"]:
            if k["name"].startswith(prefix):
                out[k["name"]] = k["status"]
    return out


def _model_arn(ctx, model_id: str) -> str:
    return f"arn:aws:bedrock:{ctx.region}::foundation-model/{model_id}"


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

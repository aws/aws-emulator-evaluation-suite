"""kbcfn-change-set-flags-embedding-model-change-as-kb-replacement."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kbcfn-change-set-flags-embedding-model-change-as-kb-replacement"
GROUP = "deploy-change-sets"
SERVICES = ["bedrock-agent", "cloudformation"]

_HERE = Path(__file__).parent
KB_TEMPLATE = _HERE / "deployments" / "kbcfn-kb-stack" / "template.json"

TITAN_V2 = "amazon.titan-embed-text-v2:0"
COHERE_EN_V3 = "cohere.embed-english-v3"
#: The two OutputKeys the KB stack exports as <stack>-<key>.
KB_OUTPUT_KEYS = ("EscalationWriteupsKBKnowledgeBaseId", "MetadataKBKnowledgeBaseId")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A change set must flag an EmbeddingModelId change as Modify/Replacement=Conditional on
    KnowledgeBaseConfiguration, and a description-only change as Modify/Replacement=False, without
    executing either — the KB ids and stack status stay put.
    """
    tok = ctx.unique_name("sim2real-kbcfn-")
    kb = _kb_estate(ctx, tok)

    model = _change_set(ctx, kb["stack"], f"{tok}-model", KB_TEMPLATE.read_text(), {
        "NamePrefix": tok, "EmbeddingModelId": COHERE_EN_V3, "Generation": "g2"})
    assert sorted(model) == ["EscalationKB", "MetadataKB"], (
        f"the model change set touches {sorted(model)!r}, expected exactly the two KBs"
    )
    for lid, rc in model.items():
        assert (rc["Action"], rc["Replacement"]) == ("Modify", "Conditional"), (
            f"{lid}: Action={rc['Action']!r} Replacement={rc['Replacement']!r}"
        )
        cfg = [d for d in rc["Details"] if d["Target"].get("Name") == "KnowledgeBaseConfiguration"]
        assert cfg, f"{lid}: no Details entry targets KnowledgeBaseConfiguration: {rc['Details']!r}"
        assert {d["Target"]["RequiresRecreation"] for d in cfg} == {"Conditionally"}, (
            f"{lid}: KnowledgeBaseConfiguration RequiresRecreation {cfg!r}"
        )
        assert "EmbeddingModelId" in {d.get("CausingEntity") for d in cfg}, (
            f"{lid}: no KnowledgeBaseConfiguration change is attributed to EmbeddingModelId: {cfg!r}"
        )

    body = json.loads(KB_TEMPLATE.read_text())
    body["Resources"]["MetadataKB"]["Properties"]["Description"] = "Metadata knowledge base, v2"
    desc = _change_set(ctx, kb["stack"], f"{tok}-desc", json.dumps(body), {
        "NamePrefix": tok, "EmbeddingModelId": TITAN_V2, "Generation": "g1"})
    assert sorted(desc) == ["MetadataKB"], f"the description change set touches {sorted(desc)!r}"
    rc = desc["MetadataKB"]
    assert (rc["Action"], rc["Replacement"]) == ("Modify", "False"), (
        f"a description change: Action={rc['Action']!r} Replacement={rc['Replacement']!r}"
    )
    targets = {d["Target"].get("Name") for d in rc["Details"]}
    assert targets == {"Description"}, f"the description change set targets {targets!r}"

    assert _stack_status(ctx, kb["stack"]) == "CREATE_COMPLETE", "a change set was executed"
    assert {k: v for k, v in _outputs(ctx, kb["stack"]).items() if k in KB_OUTPUT_KEYS} == {
        k: kb["outputs"][k] for k in KB_OUTPUT_KEYS}, "the KB ids moved without an execute"


def _change_set(ctx, stack: str, name: str, body: str, params: dict[str, str]) -> dict:
    """Create a change set, wait for it, return {LogicalResourceId: ResourceChange}, delete it."""
    cfn = ctx.client("cloudformation")
    cfn.create_change_set(StackName=stack, ChangeSetName=name, TemplateBody=body,
                          Capabilities=["CAPABILITY_IAM"],
                          Parameters=[{"ParameterKey": k, "ParameterValue": v}
                                      for k, v in params.items()])
    d = _poll(lambda: cfn.describe_change_set(StackName=stack, ChangeSetName=name),
              lambda r: r["Status"] in ("CREATE_COMPLETE", "FAILED"), timeout_s=180.0,
              interval_s=3.0, description=f"change set {name}")
    assert d["Status"] == "CREATE_COMPLETE", f"change set {name}: {d['Status']} {d.get('StatusReason')!r}"
    changes = []
    token = None
    while True:
        changes.extend(c["ResourceChange"] for c in d["Changes"])
        token = d.get("NextToken")
        if not token:
            break
        d = cfn.describe_change_set(StackName=stack, ChangeSetName=name, NextToken=token)
    cfn.delete_change_set(StackName=stack, ChangeSetName=name)
    return {c["LogicalResourceId"]: c for c in changes}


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


def _code(fn) -> str:
    """The error code fn() raises, or "" when it SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return ""


def _err(fn) -> tuple[str, str]:
    """(code, message) fn() raises, or ("", "") when it succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return "", ""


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
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {name} delete raised {type(exc).__name__}: {exc}"
                ) from exc
            return
        if rc != 0:
            raise RuntimeError(f"stack {name} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    kw = {"Capabilities": ["CAPABILITY_IAM"]} if iam else {}
    cfn.create_stack(StackName=name, TemplateBody=template.read_text(),
                     Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()],
                     Tags=[{"Key": "sim2real-check", "Value": CHECK}], **kw)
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
    """get_knowledge_base, retrying ONLY AccessDeniedException for a bounded window.

    IAM propagation lags CFN: a GetKnowledgeBase right after a CFN-created KB goes ACTIVE can be
    refused AccessDenied before it settles. Every other error, NotFound included, is unretried.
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

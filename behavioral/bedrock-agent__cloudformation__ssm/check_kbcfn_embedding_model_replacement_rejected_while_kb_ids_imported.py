"""kbcfn-embedding-model-replacement-rejected-while-kb-ids-imported."""

from __future__ import annotations

import re
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kbcfn-embedding-model-replacement-rejected-while-kb-ids-imported"
GROUP = "deploy-cross-stack-exports"
SERVICES = ["bedrock-agent", "cloudformation", "ssm"]

_HERE = Path(__file__).parent
KB_TEMPLATE = _HERE / "deployments" / "kbcfn-kb-stack" / "template.json"
AGENT_TEMPLATE = _HERE / "deployments" / "kbcfn-agent-stack" / "template.json"
AGENT_NOIMPORTS_TEMPLATE = _HERE / "deployments" / "kbcfn-agent-stack" / "template-noimports.json"
CLAIM_TEMPLATE = _HERE / "deployments" / "kbcfn-export-claim" / "template.json"

TITAN_V2 = "amazon.titan-embed-text-v2:0"
COHERE_EN_V3 = "cohere.embed-english-v3"
#: The two OutputKeys the KB stack exports as <stack>-<key>.
KB_OUTPUT_KEYS = ("EscalationWriteupsKBKnowledgeBaseId", "MetadataKBKnowledgeBaseId")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Changing the embedding model of an imported KB is refused at the EXPORT, and rolled back:
    CloudFormation cancels the update naming the export in use, the replacement KBs it created are
    deleted, and the originals keep their ids and Titan model.
    """
    tok = ctx.unique_name("sim2real-kbcfn-")
    kb = _kb_estate(ctx, tok)
    agent = _agent_estate(ctx, kb["stack"], tok)
    before = {k: kb["outputs"][k] for k in KB_OUTPUT_KEYS}

    status = _update(ctx, kb["stack"], KB_TEMPLATE, iam=True, params={
        "NamePrefix": tok, "EmbeddingModelId": COHERE_EN_V3, "Generation": "g2"})
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"an embedding-model change on an imported KB stack ended {status!r}; real AWS rolls it "
        f"back. Stack reasons: {_stack_reasons(ctx, kb['stack'])[:3]!r}"
    )
    pat = re.compile(r"Cannot update export (\S+) as it is in use by (\S+?)\.?$")
    hits = [m for m in (pat.search(r) for r in _stack_reasons(ctx, kb["stack"])) if m]
    assert len(hits) == 1, (
        f"expected exactly one 'Cannot update export ... in use by ...' cancellation, got reasons "
        f"{_stack_reasons(ctx, kb['stack'])!r}"
    )
    exported, importer = hits[0].group(1), hits[0].group(2)
    assert exported in {f"{kb['stack']}-{k}" for k in KB_OUTPUT_KEYS}, (
        f"the cancellation names export {exported!r}, not one of the KB stack's"
    )
    assert importer == agent["stack"], (
        f"the cancellation names importer {importer!r}, expected {agent['stack']!r}"
    )

    # The effect is ABSENT: exports, ids and the model are what they were.
    after = {k: v[0] for k, v in _exports(ctx, kb["stack"]).items()}
    assert after == {f"{kb['stack']}-{k}": v for k, v in before.items()}, (
        f"exports moved across a rolled-back update: {before!r} -> {after!r}"
    )
    for key, kb_id in before.items():
        got = _kb(ctx, kb_id)
        arn = got["knowledgeBaseConfiguration"]["vectorKnowledgeBaseConfiguration"][
            "embeddingModelArn"]
        assert arn == _model_arn(ctx, TITAN_V2), f"{key} {kb_id} now embeds with {arn!r}"
        assert got["status"] == "ACTIVE", f"{key} {kb_id} is {got['status']!r} after the rollback"
    # The replacements were created during the update and must be gone after the cleanup phase.
    names = _poll(lambda: _kb_names(ctx, tok), lambda d: all("-g2" not in n for n in d),
                  timeout_s=180.0, interval_s=5.0,
                  description="the rolled-back g2 replacement knowledge bases are deleted")
    assert sorted(names) == sorted([f"{tok}-escalation-kb-g1", f"{tok}-metadata-kb-g1"]), (
        f"knowledge bases under the token after rollback: {names!r}"
    )


# ===== plumbing =====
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
    """get_knowledge_base, retrying ONLY AccessDeniedException for a bounded window: a CFN-created
    KB can briefly deny the caller right after going ACTIVE. Every other error, NotFound included,
    is returned unretried.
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


def _agent_estate(ctx, kb_stack: str, tok: str) -> dict:
    """The carved bedrock-agent stack: one SSM parameter whose value Fn::Joins both imported KB ids."""
    est = _stack(ctx, name=f"{tok}-bedrock-agent", template=AGENT_TEMPLATE,
                 params={"KbStackName": kb_stack})
    assert est["status"] == "CREATE_COMPLETE", (
        f"the agent stack {est['stack']} reached {est['status']!r}; reasons: "
        f"{_stack_reasons(ctx, est['stack'])[:3]!r}"
    )
    return est


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

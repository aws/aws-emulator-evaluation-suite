"""kbcfn-cfn-created-kb-round-trips-config-and-stack-tags."""

from __future__ import annotations

import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kbcfn-cfn-created-kb-round-trips-config-and-stack-tags"
GROUP = "deploy-change-sets"
SERVICES = ["bedrock-agent", "cloudformation"]

_HERE = Path(__file__).parent
KB_TEMPLATE = _HERE / "deployments" / "kbcfn-kb-stack" / "template.json"

TITAN_V2 = "amazon.titan-embed-text-v2:0"
COHERE_EN_V3 = "cohere.embed-english-v3"
#: The two OutputKeys the KB stack exports as <stack>-<key>.
KB_OUTPUT_KEYS = ("EscalationWriteupsKBKnowledgeBaseId", "MetadataKBKnowledgeBaseId")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CFN-declared S3-Vectors knowledge base round-trips exactly what the template declared,
    down to an ABSENT embeddingModelConfiguration the template never set, and carries the three
    aws:cloudformation:* tags that tie it back to its stack.
    """
    tok = ctx.unique_name("sim2real-kbcfn-")
    kb = _kb_estate(ctx, tok)
    cfn = ctx.client("cloudformation")
    res = {r["LogicalResourceId"]: r["PhysicalResourceId"]
           for r in cfn.list_stack_resources(StackName=kb["stack"])["StackResourceSummaries"]}
    stack_id = cfn.describe_stacks(StackName=kb["stack"])["Stacks"][0]["StackId"]
    role_arn = f"arn:aws:iam::{ctx.account}:role/{res['KBRole']}"
    vbucket = kb["outputs"]["VectorBucketArn"]

    for lid, key, label, index, desc in (
            ("MetadataKB", "MetadataKBKnowledgeBaseId", "metadata", "meta-idx",
             "Metadata knowledge base"),
            ("EscalationKB", "EscalationWriteupsKBKnowledgeBaseId", "escalation",
             "esc-idx", "Escalation writeups knowledge base")):
        kb_id = kb["outputs"][key]
        assert res[lid] == kb_id, f"{lid} physical id {res[lid]!r} != exported {kb_id!r}"
        got = _kb(ctx, kb_id)
        assert got["name"] == f"{tok}-{label}-kb-g1", f"{lid} name {got['name']!r}"
        assert got.get("description") == desc, f"{lid} description {got.get('description')!r}"
        assert got["roleArn"] == role_arn, f"{lid} role {got['roleArn']!r} != {role_arn!r}"
        cfg = got["knowledgeBaseConfiguration"]
        assert cfg["type"] == "VECTOR", f"{lid} type {cfg['type']!r}"
        vec = cfg["vectorKnowledgeBaseConfiguration"]
        assert vec["embeddingModelArn"] == _model_arn(ctx, TITAN_V2), f"{lid} model {vec!r}"
        assert "embeddingModelConfiguration" not in vec, (
            f"{lid} grew an embeddingModelConfiguration the template never declared: {vec!r}"
        )
        st = got["storageConfiguration"]
        assert st["type"] == "S3_VECTORS", f"{lid} storage type {st['type']!r}"
        assert st["s3VectorsConfiguration"] == {"vectorBucketArn": vbucket, "indexName": index}, (
            f"{lid} storage {st['s3VectorsConfiguration']!r}"
        )
        idx = ctx.client("s3vectors").get_index(vectorBucketName=f"{tok}-vec",
                                                indexName=index)["index"]
        assert (idx["dataType"], idx["dimension"], idx["distanceMetric"]) == (
            "float32", 1024, "cosine"), f"{index}: {idx!r}"
        tags_ = ctx.client("bedrock-agent").list_tags_for_resource(
            resourceArn=got["knowledgeBaseArn"])["tags"]
        cfn_tags = {k: v for k, v in tags_.items() if k.startswith("aws:cloudformation:")}
        assert cfn_tags == {"aws:cloudformation:stack-name": kb["stack"],
                            "aws:cloudformation:stack-id": stack_id,
                            "aws:cloudformation:logical-id": lid}, (
            f"{lid} carries CloudFormation tags {cfn_tags!r}"
        )


# ===== helpers =====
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
            if not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist")):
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
    """get_knowledge_base, retrying ONLY AccessDeniedException for a bounded window.

    The first GetKnowledgeBase seconds after a CFN-created KB went ACTIVE can be refused
    AccessDenied for the caller, with the identical call succeeding shortly after. Every other
    error, NotFound included, is returned to the caller unretried.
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

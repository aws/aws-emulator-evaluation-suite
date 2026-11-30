"""kbcfn-e2e-bedrock-kb-embedding-model-cfn-deps-lifecycle."""

from __future__ import annotations

import contextlib
import json
import re
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kbcfn-e2e-bedrock-kb-embedding-model-cfn-deps-lifecycle"
GROUP = "deploy-e2e-lifecycle"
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


#: FOUR phases: nothing seeds state ahead of the solve, so there is no `setup` phase here.
PHASES = ("deploy", "solve", "cleanup", "destroy")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploy a KB stack and an agent stack that imports its export ids, derive the import
    dependencies live from the agent template and the export index, prove that derivation
    read-only, then destroy in the only order CloudFormation permits (importer first)."""
    trajectory = _Trajectory
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST

    tok = ctx.unique_name("sim2real-kbcfn-")
    with j.phase("deploy"):
        kb = _kb_estate(ctx, tok)
        agent = _agent_estate(ctx, kb["stack"], tok)
        for key in KB_OUTPUT_KEYS:
            assert _kb(ctx, kb["outputs"][key])["status"] == "ACTIVE", f"{key} is not ACTIVE"

    with j.phase("solve"):
        snap = _snapshot(ctx, tok, (kb["stack"], agent["stack"]))
        answer, fired = _solve(ctx, tok)
        # The frozen sequence is graded.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert sorted(answer) == sorted(trajectory.ANSWER_FIELDS), (
            f"the replay produced fields {sorted(answer)!r}, expected {trajectory.ANSWER_FIELDS!r}"
        )
        assert answer["agent_stack"] == agent["stack"], f"solve located {answer['agent_stack']!r}"
        assert answer["kb_stack"] == kb["stack"], f"solve attributed the imports to {answer['kb_stack']!r}"
        want = sorted(f"{kb['stack']}-{k}" for k in KB_OUTPUT_KEYS)
        assert answer["imports"] == want, (
            f"solve derived imports {answer['imports']!r} from the agent template, the KB stack "
            f"exports {want!r} — the import list IS the task's answer"
        )
        assert answer["importers"] == {n: [agent["stack"]] for n in want}, (
            f"ListImports disagrees with the template-derived graph: {answer['importers']!r}"
        )

    with j.phase("cleanup"):
        # COSMETIC: no autoDeleteObjects-style construct survives the carve, so destroy does not
        # depend on this phase. It asserts what a read-only task must be able to claim.
        after = _snapshot(ctx, tok, (kb["stack"], agent["stack"]))
        assert after == snap, (
            f"the estate moved across a READ-ONLY solve: {snap!r} -> {after!r}"
        )

    with j.phase("destroy"):
        assert agent["destroy"]() == 0, "the agent (importer) stack did not reach DELETE_COMPLETE"
        for key in KB_OUTPUT_KEYS:
            export_name = f"{kb['stack']}-{key}"
            code, message = _err(lambda n=export_name: ctx.client("cloudformation").list_imports(
                ExportName=n))
            assert code == "ValidationError", (
                f"{key} is still listed as imported after the importer was deleted (got {code!r})"
            )
            assert message == f"Export '{export_name}' is not imported by any stack.", (
                f"ListImports({export_name!r}) raised ValidationError with message {message!r}"
            )
        assert kb["destroy"]() == 0, "the KB stack did not reach DELETE_COMPLETE"
        for stack in (agent["stack"], kb["stack"]):
            # BY NAME: the stack-id form keeps describing deleted resources.
            code, message = _err(lambda s=stack: ctx.client("cloudformation").describe_stack_resources(
                StackName=s))
            assert code == "ValidationError", (
                f"CloudFormation still describes resources for deleted stack {stack!r} ({code!r})"
            )
            assert message == f"Stack with id {stack} does not exist", (
                f"DescribeStackResources on deleted stack {stack!r} raised ValidationError with "
                f"message {message!r}"
            )
        assert _exports(ctx, tok) == {}, f"exports outlived their stacks: {_exports(ctx, tok)!r}"
        assert kb["destroy"]() == 0 and agent["destroy"]() == 0, "a second destroy must be a no-op"


class _Trajectory:
    """The FROZEN SDK-operation sequence the solve must fire (first occurrence only), verified on
    real AWS. The derivations the solve computes from those calls are NOT frozen."""

    OPS: tuple[tuple[str, str], ...] = (
        ("cloudformation", "DescribeStacks"),
        ("cloudformation", "GetTemplate"),
        ("cloudformation", "ListExports"),
        ("cloudformation", "ListImports"),
    )

    ANSWER_FIELDS: tuple[str, ...] = ("agent_stack", "kb_stack", "imports", "importers")


def _import_names(node, params: dict[str, str]) -> list[str]:
    """Every Fn::ImportValue in a template document, resolving a Fn::Sub of stack parameters."""
    out: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "Fn::ImportValue":
                if isinstance(v, str):
                    out.append(v)
                elif isinstance(v, dict) and isinstance(v.get("Fn::Sub"), str):
                    out.append(re.sub(r"\$\{([^}]+)\}", lambda m: params[m.group(1)], v["Fn::Sub"]))
                else:
                    raise AssertionError(f"an ImportValue shape the replay cannot resolve: {v!r}")
            else:
                out.extend(_import_names(v, params))
    elif isinstance(node, list):
        for v in node:
            out.extend(_import_names(v, params))
    return out


def _solve(ctx, tok: str) -> tuple[dict, tuple]:
    cfn = ctx.client("cloudformation")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("cloudformation", "DescribeStacks")
    stacks = [s for page in cfn.get_paginator("describe_stacks").paginate()
              for s in page["Stacks"]]
    agents = [s for s in stacks if f"{tok}-bedrock-agent" in s["StackName"]]
    assert len(agents) == 1, f"solve located agent stacks {[s['StackName'] for s in agents]!r}"
    agent = agents[0]
    params = {p["ParameterKey"]: p["ParameterValue"] for p in agent.get("Parameters", [])}

    op("cloudformation", "GetTemplate")
    body = cfn.get_template(StackName=agent["StackName"])["TemplateBody"]
    doc = json.loads(body) if isinstance(body, str) else body
    imports = sorted(set(_import_names(doc, params)))

    op("cloudformation", "ListExports")
    exporters = {n: sid for n, (_v, sid) in _exports(ctx, tok).items()}
    owners = {exporters.get(n, "") for n in imports}
    assert len(owners) == 1 and "" not in owners, (
        f"the imports {imports!r} are exported by {owners!r}, expected exactly one stack"
    )
    kb_stack = next(s["StackName"] for s in stacks if s["StackId"] in owners)

    op("cloudformation", "ListImports")
    importers = {n: _imports(ctx, n) for n in imports}
    return {"agent_stack": agent["StackName"], "kb_stack": kb_stack, "imports": imports,
            "importers": importers}, tuple(fired)


def _snapshot(ctx, tok: str, stacks: tuple[str, ...]) -> dict:
    """Status + LastUpdatedTime of each stack, every export under the token, and every KB status."""
    cfn = ctx.client("cloudformation")
    out: dict = {"exports": _exports(ctx, tok), "kbs": _kb_names(ctx, tok)}
    for s in stacks:
        d = cfn.describe_stacks(StackName=s)["Stacks"][0]
        out[s] = (d["StackStatus"], str(d.get("LastUpdatedTime")))
    return out


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check."""

    def __init__(self, phases: tuple[str, ...]) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}"
            ) from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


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
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(
                f"stack {name} delete raised {type(exc).__name__}: {exc}"
            ) from exc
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
    """get_knowledge_base, retrying ONLY AccessDeniedException for a bounded window: the first
    GetKnowledgeBase seconds after a CFN-created KB goes ACTIVE can still be refused AccessDenied
    for the caller before the identical call succeeds. Every other error, NotFound included, is
    returned to the caller unretried.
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

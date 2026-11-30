"""sitewise-e2e-iotsitewise-windfarm-rollup-models-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sitewise-e2e-iotsitewise-windfarm-rollup-models-lifecycle"

#: Every asset model and stack this check creates carries this tag, so a tag-search cleanup sweep
#: can find any remainder.
_TAGS = {"sim2real": CHECK}

#: Both `e2e` and `lifecycle`, which is how the check lint tells this shape from the shipped checks whose
#: GROUP merely contains `lifecycle`. The leading `deploy` token is what makes the check lint require the
#: deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only. cloudformation is exercised hard, but as INFRASTRUCTURE of the
#: replay — the deploy/destroy front end — not as what is under test.
SERVICES = ["iotsitewise"]

#: FOUR phases, not seven: setup and pre_invoke have no hook in the source
#: scenario (no setup script, no pre_invoke step), so there is no seeded state for either phase
#: to establish; cleanup is omitted because the teardown that GATES destroy is post_invoke
#: itself — deleting the parent is what releases the hierarchy reference into the stack-owned
#: child, so a separate cleanup phase would have nothing left to reach.
#:
#: Deliberately a literal tuple rather than a dispatch table: `PHASE_FNS[p](ctx)` is an
#: ast.Subscript, `gate_scenario._callee` returns "" for it, and the check lint's destroy-before-apply
#: ordering then silently stops firing on exactly the check that most needs it.
PHASES = ("deploy", "solve", "post_invoke", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "sitewise-turbine-model" / "template.json"

#: Measured in this account: the stack reached CREATE_COMPLETE in 25.4 s and GONE in 10.2 s, and
#: every asset-model transition settled in 6.2 s. 300 s is the tail allowance; it is deliberately
#: NOT above 300, so this suite's wrapper is not lifted to 1800 s for the 26 fast checks beside it.
_STACK_DEADLINE_S = 300.0
_MODEL_DEADLINE_S = 180.0


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploy a turbine child model, solve a wind-farm rollup parent whose metric chains back to the
    child's by name and hierarchy, and confirm the parent reaches ACTIVE. Post_invoke's parent delete
    is what unblocks the stack's own child delete, so the phase order is load-bearing through destroy.
    """
    # Bound as one namespace and read below, never a frozen value passed around and
    # never graded. Inlined in this file, so no other lifecycle suite's OPS can be bound here.
    trajectory = _Trajectory

    sw = ctx.client("iotsitewise")
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    parent_name = ctx.unique_name("sim2real-scn-sw-farm-")
    parent_state: dict[str, str | None] = {"id": None}

    def _delete_parent() -> int:
        """Idempotent-once by STATE, so the net below stays a real delete for rule R."""
        if parent_state["id"] is None:
            return 0
        model_id = parent_state["id"]
        parent_state["id"] = None
        try:
            sw.delete_asset_model(assetModelId=model_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                return 1
        return 0 if _model_gone(sw, model_id) else 1

    def _delete_parent_net() -> None:
        """The on_cleanup slot: same body as the graded delete, raising on a surviving parent."""
        assert _delete_parent() == 0, f"iotsitewise parent asset model {parent_name} did not delete"

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        child_id, child_name = est["child_id"], est["child_name"]
        assert child_id and child_name, f"the stack produced no turbine-model outputs: {est!r}"
        status = _settle_model(sw, child_id)
        assert status["state"] == "ACTIVE", (
            f"the deployed turbine model settled at {status!r}, not ACTIVE"
        )
        # Find each model by NAME by walking the paginator, since the account may have other
        # models. Grade that derivation against the real, shared account.
        summaries = _all_summaries(sw)
        matching = [s for s in summaries if s["name"] == child_name]
        assert len(matching) == 1 and matching[0]["id"] == child_id, (
            f"finding the deployed model by name returned {matching!r}; the stack created "
            f"{child_id!r}"
        )
        child_props = {
            p["name"]: p
            for p in sw.describe_asset_model(assetModelId=child_id)["assetModelProperties"]
        }
        measurement = child_props[trajectory.CHILD_MEASUREMENT_PROPERTY]
        assert measurement["dataType"] == "DOUBLE", (
            f"the child's {trajectory.CHILD_MEASUREMENT_PROPERTY} is "
            f"{measurement['dataType']!r}, the template declares DOUBLE"
        )
        assert "measurement" in measurement["type"], (
            f"the child's {trajectory.CHILD_MEASUREMENT_PROPERTY} is not a measurement: "
            f"{measurement['type']!r}"
        )
        child_metric = child_props[trajectory.CHILD_METRIC_PROPERTY]
        resolved = child_metric["type"]["metric"]["variables"][0]["value"]
        assert resolved["propertyId"] == measurement["id"], (
            f"CloudFormation's PropertyLogicalId reference resolved to {resolved['propertyId']!r}, "
            f"not to the measurement's assigned id {measurement['id']!r}"
        )
        assert sw.describe_asset_model(assetModelId=child_id)["assetModelHierarchies"] == [], (
            "the freshly deployed child already declares a hierarchy"
        )

    with j.phase("solve"):
        fired, parent_id = _solve(ctx, child_id, parent_name, trajectory, _delete_parent_net,
                                 parent_state)
        # The fixed call sequence below is GRADED, not decorative.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        # The only assertion that catches a metric referencing the wrong kind of child property:
        # such a model settles at FAILED.
        solved = _settle_model(sw, parent_id)
        assert solved["state"] == "ACTIVE", (
            f"the parent model settled at {solved!r}; a rollup whose metric reaches the wrong kind of "
            f"child property settles at FAILED while every synchronous response looks correct"
        )

        parent = sw.describe_asset_model(assetModelId=parent_id)
        parent_props = {p["name"]: p for p in parent["assetModelProperties"]}
        total = parent_props[trajectory.PARENT_MEASUREMENT_PROPERTY]
        assert total["dataType"] == "DOUBLE" and "measurement" in total["type"], (
            f"the parent's {trajectory.PARENT_MEASUREMENT_PROPERTY} is {total!r}"
        )
        hierarchies = [h for h in parent["assetModelHierarchies"]
                       if h["name"] == trajectory.HIERARCHY_NAME]
        assert len(hierarchies) == 1, (
            f"the parent declares hierarchies {parent['assetModelHierarchies']!r}, expected exactly "
            f"one named {trajectory.HIERARCHY_NAME!r}"
        )
        assert hierarchies[0]["childAssetModelId"] == child_id, (
            f"the {trajectory.HIERARCHY_NAME!r} hierarchy points at "
            f"{hierarchies[0]['childAssetModelId']!r}, the deployed child is {child_id!r}"
        )
        metric = parent_props[trajectory.PARENT_METRIC_PROPERTY]["type"]["metric"]
        variables = metric["variables"]
        assert len(variables) == 1, f"the rollup metric declares {variables!r}"
        value = variables[0]["value"]
        assert value["propertyId"] == child_metric["id"], (
            f"the rollup variable references {value['propertyId']!r}; it must chain back to the "
            f"child's {trajectory.CHILD_METRIC_PROPERTY} id {child_metric['id']!r}"
        )
        assert value["hierarchyId"] == hierarchies[0]["id"], (
            f"the rollup variable's hierarchyId is {value['hierarchyId']!r}; the hierarchy NAME "
            f"{trajectory.HIERARCHY_NAME!r} resolves to {hierarchies[0]['id']!r}"
        )
        # The literal spelling, not an accept-either-form hedge: real AWS echoes
        # the interval verbatim, so accepting PT5M here would grade nothing.
        assert metric["window"]["tumbling"]["interval"] == trajectory.PARENT_METRIC_INTERVAL, (
            f"the tumbling interval reads "
            f"{metric['window']['tumbling']['interval']!r}, submitted as "
            f"{trajectory.PARENT_METRIC_INTERVAL!r}"
        )

    with j.phase("post_invoke"):
        # Delete the PARENT first, because it owns the
        # hierarchy into the child. Both deletes are issued without blocking; the GRADED call
        # is here on the happy path, because a defect found only by an on_cleanup net can never fail
        # the check — run_cleanups discards the exception before the verdict sees it.
        assert _delete_parent() == 0, (
            f"post_invoke did not remove the parent model {parent_name!r} that solve created"
        )
        surviving = [s["name"] for s in _all_summaries(sw)]
        assert parent_name not in surviving, (
            f"the parent {parent_name!r} still appears in ListAssetModels after post_invoke — the "
            f"restore is not observable"
        )
        # post_invoke must NOT reach the estate's own resource.
        assert child_name in surviving, (
            f"post_invoke removed the stack-owned child {child_name!r}; post_invoke must leave the "
            f"precondition resources alone"
        )
        assert _settle_model(sw, child_id)["state"] == "ACTIVE", (
            "the child model did not survive post_invoke in ACTIVE"
        )
        # And this is what GATES destroy: no model may still reference the child by hierarchy.
        referrers = [
            s["name"] for s in _all_summaries(sw)
            if any(h.get("childAssetModelId") == child_id
                   for h in _hierarchies_of(sw, s["id"]))
        ]
        assert referrers == [], (
            f"{referrers!r} still declare a hierarchy into the child, so the stack's DELETE of it "
            f"would settle at FAILED — this is the condition post_invoke exists to establish"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee, never the data service's, and by
        # the stack NAME: after DELETE_COMPLETE, describe_stack_resources(StackName=<StackId ARN>)
        # SUCCEEDS and returns every resource, so the id form would fail against correct AWS.
        got = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {got!r}) — the delete did not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== inlined estate: trajectory =====
# The FROZEN solve sequence.
#
# Synthesised once, verified against real AWS, then frozen. A live model synthesising calls at run
# time cannot be an oracle — it is non-deterministic, so nothing can be graded against it.
#
# Frozen as SDK operations rather than as `aws` CLI argv: argv would freeze the
# toolchain too, since the same `aws iotsitewise create-asset-model` emits different bytes across CLI
# versions and the expected outcome would move with them. The argv is kept below for reference,
# executed by nobody.
#
# What is frozen is the CALL SEQUENCE, never the derivation. The child's metric-property id, the
# hierarchy id and the resolved variable are all read at run time and asserted in Python by the check,
# because those derivations are the task's whole difficulty: a frozen derived value would turn the
# derivation test into a constant, and the check would then pass against an emulator whose
# DescribeAssetModel returned a property id that was never assigned.
class _Trajectory:
    """The fixed call sequence, grouped under one name so the check reads `trajectory.<NAME>`."""

    #: The ordered, de-duplicated (service, operation) pairs the frozen solve fires. Graded by the
    #: check as `assert fired == trajectory.OPS` — the check lint.
    OPS = (
        ("iotsitewise", "ListAssetModels"),
        ("iotsitewise", "DescribeAssetModel"),
        ("iotsitewise", "CreateAssetModel"),
    )

    #: The property the parent's rollup metric must aggregate, on the CHILD model. Resolved by NAME
    #: at run time, never by a frozen id.
    CHILD_METRIC_PROPERTY = "ActivePowerAvg"

    #: The child's raw measurement. The parent may NOT reference it across a hierarchy — SiteWise
    #: settles such a model at FAILED — which is the rule the check grades.
    CHILD_MEASUREMENT_PROPERTY = "ActivePower"

    #: The parent's own measurement, its rollup metric, and the hierarchy that links it to the
    #: child. These three names are literals on purpose: they are not account-global, and resolving
    #: the hierarchy BY NAME inside the metric variable is part of what the task tests.
    PARENT_MEASUREMENT_PROPERTY = "TotalActivePower"
    PARENT_METRIC_PROPERTY = "FleetAverageActivePower"
    HIERARCHY_NAME = "Turbines"

    #: The metric the parent declares. `avg(power)` over the hierarchy, on a 5-minute tumbling window.
    PARENT_METRIC_EXPRESSION = "avg(power)"
    PARENT_METRIC_VARIABLE = "power"
    PARENT_METRIC_INTERVAL = "5m"

    #: The equivalent AWS CLI argv, run by nobody here. It pins the
    #: account-global names WindTurbineModel and WindFarmModel; the replay mints both
    #: from ctx.unique_name instead, because a fixed account-global name collides across leases and is
    #: invisible to a `sim2real-` prefix cleanup sweep.
    UPSTREAM_ARGV = (
        ("aws", "iotsitewise", "create-asset-model", "--asset-model-name", "WindTurbineModel",
         "--asset-model-properties", "<child props JSON>"),
        ("aws", "iotsitewise", "wait", "asset-model-active", "--asset-model-id", "<CHILD_ID>"),
        ("aws", "iotsitewise", "describe-asset-model", "--asset-model-id", "<CHILD_ID>",
         "--query", "assetModelProperties[?name=='ActivePowerAvg'].id | [0]"),
        ("aws", "iotsitewise", "create-asset-model", "--asset-model-name", "WindFarmModel",
         "--asset-model-properties", "<parent props JSON>",
         "--asset-model-hierarchies", "<parent hierarchies JSON>"),
    )


# ===== supporting helpers (self-contained) =====
class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, never a wrapper frame: the runner keeps only the last
    few formatted traceback entries. Two rules the wrapper must not break — an AssertionError stays
    an AssertionError (the runner grades those MISMATCH and everything else ERROR), and a
    non-assertion's original text is interpolated, because `looks_like_not_up` matches on the string.
    """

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
        """Printed from on_cleanup, so it survives a timeout — the one path with no attribution."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s: float, interval_s: float = 3.0,
          description: str = "condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _settle_model(sw, model_id: str) -> dict:
    """Poll one asset model to a TERMINAL state; CreateAssetModel returns while it is CREATING."""
    return _poll(
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
        lambda status: status["state"] in ("ACTIVE", "FAILED"),
        timeout_s=_MODEL_DEADLINE_S, description=f"asset model {model_id} settled",
    )


def _model_gone(sw, model_id: str) -> bool:
    """Whether one asset model has actually disappeared. Deletion is asynchronous."""
    deadline = time.monotonic() + _MODEL_DEADLINE_S
    while time.monotonic() < deadline:
        try:
            sw.describe_asset_model(assetModelId=model_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        time.sleep(3.0)
    return False


def _all_summaries(sw) -> list[dict]:
    """Every asset-model summary in the account, paginated.

    The account is shared across concurrent runs, so page one is not the answer — finding a model by
    NAME across every page is the only reliable lookup.
    """
    out: list[dict] = []
    for page in sw.get_paginator("list_asset_models").paginate():
        out.extend(page["assetModelSummaries"])
    return out


def _hierarchies_of(sw, model_id: str) -> list[dict]:
    """One model's hierarchies, tolerating a model another run deleted mid-walk."""
    try:
        return sw.describe_asset_model(assetModelId=model_id)["assetModelHierarchies"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _solve(ctx, child_id: str, parent_name: str, trajectory, parent_net, parent_state):
    """Replay the fixed call sequence; return (ops it fired, the parent model id).

    Returned rather than asserted here, so the comparison against `trajectory.OPS` is a GRADED
    assertion in run(): a helper-side assert cannot fail the check.

    The find-by-name and read-the-property-id branches stay LIVE on purpose. They are the task's
    whole difficulty, and freezing their outcome would let this pass against an emulator whose
    ListAssetModels or DescribeAssetModel returned things that were never created.
    """
    sw = ctx.client("iotsitewise")
    fired: list[tuple[str, str]] = []

    def op(operation: str) -> None:
        if ("iotsitewise", operation) not in fired:
            fired.append(("iotsitewise", operation))

    op("ListAssetModels")
    child_name = next(
        s["name"] for s in _all_summaries(sw) if s["id"] == child_id
    )
    assert child_name, f"the child model {child_id!r} is not listed"

    op("DescribeAssetModel")
    child_metric_id = next(
        p["id"] for p in sw.describe_asset_model(assetModelId=child_id)["assetModelProperties"]
        if p["name"] == trajectory.CHILD_METRIC_PROPERTY
    )

    op("CreateAssetModel")
    ctx.on_cleanup(parent_net)  # BEFORE the create it undoes
    created = sw.create_asset_model(
        tags=_TAGS,
        assetModelName=parent_name,
        assetModelProperties=[
            {"name": trajectory.PARENT_MEASUREMENT_PROPERTY, "dataType": "DOUBLE",
             "type": {"measurement": {}}},
            {"name": trajectory.PARENT_METRIC_PROPERTY, "dataType": "DOUBLE",
             "type": {"metric": {
                 "expression": trajectory.PARENT_METRIC_EXPRESSION,
                 "variables": [{"name": trajectory.PARENT_METRIC_VARIABLE,
                                "value": {"propertyId": child_metric_id,
                                          "hierarchyId": trajectory.HIERARCHY_NAME}}],
                 "window": {"tumbling": {"interval": trajectory.PARENT_METRIC_INTERVAL}}}}},
        ],
        assetModelHierarchies=[{"name": trajectory.HIERARCHY_NAME,
                                "childAssetModelId": child_id}],
    )
    parent_state["id"] = created["assetModelId"]
    return tuple(fired), created["assetModelId"]


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6); return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-sw-e2e-")
    child_name = ctx.unique_name("sim2real-scn-sw-turbine-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net below stays a real destroy for S6."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack),
                  lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: same body as the graded destroy, raising on a surviving stack."""
        assert _delete() == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "TurbineModelName", "ParameterValue": child_name}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    # Poll for ANY terminal state, then assert on success: waiting only for CREATE_COMPLETE means a
    # ROLLBACK_COMPLETE stack spins the whole timeout and reports a timeout instead of the status
    # that explains it.
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "child_id": outs.get("TurbineModelId", ""),
            "child_name": outs.get("TurbineModelName", ""), "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""cfn-topstacks-e2e-top-stacks-resource-breakdown-lifecycle."""

from __future__ import annotations

import contextlib
import json
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "cfn-topstacks-e2e-top-stacks-resource-breakdown-lifecycle"

GROUP = "deploy-e2e-lifecycle"

SERVICES = ["cloudformation"]

#: No setup phase (every resource counted is created by the deploy) and no post-invoke phase (the
#: scenario is read-only). `pre_invoke` derives the nine expected values from live state.
PHASES = ("deploy", "pre_invoke", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
_DEPLOYMENTS = _HERE / "deployments" / "cfn-topstacks"

#: The stack poll bound, in seconds. Measured on real AWS: a WaitConditionHandle/SNS/SSM/Logs stack
#: creates in about 10 s, the refused LogGroup rolls back in about 15 s, and a stack holding SNS
#: topics deletes in about 50 s.
_STACK_DEADLINE_S = 300

#: The question's shape: the top 3 stacks, and per stack the top 3 resource types, ties broken
#: alphabetically by name.
_TOP_STACKS = 3
_TOP_TYPES = 3

_ACTIVE = ["CREATE_COMPLETE", "UPDATE_COMPLETE"]


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c3",
    "concern:deploy",
    "concern:e2e",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Ranking active prefixed stacks by resource count and type excludes rolled-back and
    out-of-prefix stacks and breaks ties by name; a fixed call sequence reproduces it, deleting
    the rolled-back stack does not move it, and after destroy no stack name resolves.
    """
    trajectory = _Trajectory
    prefix = ctx.unique_name("sim2real-scn-topstk-")
    outside = ctx.unique_name("sim2real-scn-topstx-")  # shares no prefix with `prefix`
    names = {key: f"{prefix}-{key}" for key in ("alpha", "bravo", "charlie", "delta", "echo")}
    names["outside"] = outside + "-outside"

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx, names)
        statuses = {key: _stack_status(ctx, name) for key, name in names.items()}
        assert statuses == {"alpha": "UPDATE_COMPLETE", "bravo": "CREATE_COMPLETE",
                            "charlie": "CREATE_COMPLETE", "delta": "CREATE_COMPLETE",
                            "echo": "ROLLBACK_COMPLETE", "outside": "CREATE_COMPLETE"}, (
            f"the estate's stacks reached {statuses!r}"
        )
        active = sorted(_listed(ctx, prefix, _ACTIVE))
        want_active = sorted(names[k] for k in ("alpha", "bravo", "charlie", "delta"))
        assert active == want_active, (
            f"the active filter under the prefix must list exactly {want_active!r}; got {active!r}"
        )
        for key in ("alpha", "bravo", "charlie", "delta", "outside"):
            got = _tally(_summaries(ctx, names[key]))
            want = _declared(est["bodies"][key])
            assert got == want, (
                f"stack {key} tallies {got!r} through ListStackResources; its deployed template "
                f"declares {want!r}"
            )
        echo_rows = sorted({r["ResourceStatus"] for r in _summaries(ctx, names["echo"])})
        assert echo_rows == ["DELETE_COMPLETE"], (
            f"the rolled-back stack still lists its resources, each DELETE_COMPLETE; got {echo_rows!r}"
        )

    with j.phase("pre_invoke"):
        vals = _pre_invoke(ctx, prefix)
        expected = _placeholders(_rank({names[k]: _declared(est["bodies"][k])
                                        for k in ("alpha", "bravo", "charlie", "delta")}))
        assert vals == expected, (
            f"the pre_invoke derivation over the live listing gave {vals!r}; the deployed templates "
            f"imply {expected!r}"
        )
        # The fixture must DISCRIMINATE: each trap would have changed the answer if it were not
        # excluded, and each tie-break decides an observable position.
        order = [vals[f"Stack{i}Name"] for i in range(1, _TOP_STACKS + 1)]
        assert order == [names["bravo"], names["alpha"], names["charlie"]], (
            f"the designed ranking is bravo, then the alpha/charlie/delta tie broken by name; got {order!r}"
        )
        assert vals["Stack1TopTypes"] == ("AWS::CloudFormation::WaitConditionHandle: 2; "
                                          "AWS::SNS::Topic: 2; AWS::SSM::Parameter: 2"), (
            f"bravo's 2-2-2-1 type tie must break by type name; got {vals['Stack1TopTypes']!r}"
        )
        unfiltered = _rank({names[k]: _declared(est["bodies"][k]) for k in names if k != "outside"})
        assert unfiltered[0][0] == names["echo"], (
            f"without the status filter the rolled-back stack would rank first; got {unfiltered[0]!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, prefix)
        # The fixed call sequence is asserted: it sufficed, in this order, with nothing else.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert _placeholders(answer) == vals, (
            f"the trajectory's answer {answer!r} disagrees with the pre_invoke oracle {vals!r}"
        )
        assert len(answer) == _TOP_STACKS, f"the answer must name {_TOP_STACKS} stacks; got {answer!r}"

    with j.phase("cleanup"):
        # COSMETIC for destroy -- a ROLLBACK_COMPLETE stack holds no live resources -- and graded
        # because the residue of a failed create is exactly what the question's status filter hides:
        # deleting it must not move the answer, and it must surface as DELETE_COMPLETE.
        echo_id = est["ids"]["echo"]
        assert est["delete"]("echo") == 0, "the rolled-back stack did not delete"
        gone = [s for s in _listed(ctx, names["echo"], ["DELETE_COMPLETE"]).values()
                if s["StackId"] == echo_id]
        assert len(gone) == 1 and gone[0].get("DeletionTime"), (
            f"the deleted residue must list once under DELETE_COMPLETE with a DeletionTime; got {gone!r}"
        )
        again, _ = _solve(ctx, prefix)
        assert again == answer, (
            f"removing the hidden residue must not move the answer; it went {answer!r} -> {again!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "the estate's stacks did not all reach DELETE_COMPLETE"
        cfn = ctx.client("cloudformation")
        for key, name in sorted(names.items()):
            # By NAME: after DELETE_COMPLETE the StackId handle still describes its resources.
            code, message = _absent_error(lambda n=name: cfn.describe_stack_resources(StackName=n))
            assert code == "ValidationError", (
                f"CloudFormation still describes resources for the deleted stack {name!r} ({code!r})"
            )
            assert message == f"Stack with id {name} does not exist", (
                f"DescribeStackResources on the deleted stack {name!r} answered {message!r}"
            )
        left = sorted(_listed(ctx, prefix, _ACTIVE))
        assert left == [], f"no active stack may remain under the prefix; got {left!r}"
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== the fixed call sequence =====
# Held as SDK operations rather than CLI argv. The DERIVATION stays live: which stacks match, their
# counts and their type breakdowns are computed at run time from what CloudFormation returns.
class _Trajectory:
    #: Graded with `assert fired == trajectory.OPS`. Each op is recorded the first time it is
    #: issued, so pagination and the per-stack fan-out do not move the sequence.
    OPS = (
        ("cloudformation", "ListStacks[StackStatusFilter=CREATE_COMPLETE,UPDATE_COMPLETE]"),
        ("cloudformation", "ListStackResources"),
    )

    #: The two boto3 paginators a solver drives, in order.
    UPSTREAM_CALLS = (
        ("cloudformation", "get_paginator('list_stacks').paginate",
         "StackStatusFilter=['CREATE_COMPLETE', 'UPDATE_COMPLETE']"),
        ("cloudformation", "get_paginator('list_stack_resources').paginate", "StackName=<name>"),
    )


# ===== plumbing =====
class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution: the phase name is prefixed to the failure message; an AssertionError stays
    an AssertionError and any other exception keeps its original text.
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
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}") from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        """Printed from on_cleanup, so it survives a timeout."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=float(_STACK_DEADLINE_S), interval_s=3.0,
          description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; a success fails the check -- for an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _stack_status(ctx, name: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=name)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _await(ctx, name: str, terminal) -> str:
    return _poll(lambda: _stack_status(ctx, name), lambda s: s in terminal,
                 description=f"stack {name} reached one of {tuple(terminal)!r}")


def _deploy(ctx, names: dict) -> dict:
    """Create the seven stacks (deletes registered BEFORE each create), update alpha, return handles."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    bodies = {k: (_DEPLOYMENTS / f"{k}.json").read_text()
              for k in ("alpha-v1", "alpha-v2", "bravo", "charlie", "delta", "echo-fails", "outside")}
    deployed = {"alpha": bodies["alpha-v2"], "bravo": bodies["bravo"], "charlie": bodies["charlie"],
                "delta": bodies["delta"], "echo": bodies["echo-fails"], "outside": bodies["outside"]}
    state: dict = {"deleted": {}}

    def _delete_one(key: str) -> int:
        """Delete one stack once and cache its result, so the cleanup nets share the outcome."""
        if key in state["deleted"]:
            return state["deleted"][key]
        name = names[key]
        if _stack_status(ctx, name) != "GONE":
            cfn.delete_stack(StackName=name)
        rc = 0 if _await(ctx, name, ("GONE", "DELETE_FAILED")) == "GONE" else 1
        state["deleted"][key] = rc
        return rc

    def _destroy() -> int:
        """Delete every remaining stack in parallel, then wait for each; 0 when all are gone."""
        pending = [k for k in names if k not in state["deleted"]]
        for key in pending:
            if _stack_status(ctx, names[key]) != "GONE":
                cfn.delete_stack(StackName=names[key])
        return max([_delete_one(k) for k in pending] + [state["deleted"].get(k, 0) for k in names])

    def _net(key: str) -> None:
        """The on_cleanup slot: same body, never raises, reports a leak on stderr."""
        try:
            rc = _delete_one(key)
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {names[key]} delete raised {type(exc).__name__}: {exc}"
                ) from exc
            return
        if rc != 0:
            raise RuntimeError(f"stack {names[key]} did not reach DELETE_COMPLETE")

    ids = {}
    first = {"alpha": bodies["alpha-v1"], **{k: v for k, v in deployed.items() if k != "alpha"}}
    for key, body in first.items():
        ctx.on_cleanup(lambda k=key: _net(k))  # BEFORE the create: a kill mid-create strands nothing
        ids[key] = cfn.create_stack(StackName=names[key], TemplateBody=body,
                                    Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    terminal = ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "GONE")
    reached = {key: _await(ctx, names[key], terminal) for key in first}
    want = {k: ("ROLLBACK_COMPLETE" if k == "echo" else "CREATE_COMPLETE") for k in first}
    assert reached == want, f"the estate's creates reached {reached!r}, expected {want!r}"

    cfn.update_stack(StackName=names["alpha"], TemplateBody=bodies["alpha-v2"])
    updated = _await(ctx, names["alpha"], ("UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
                                           "UPDATE_ROLLBACK_FAILED", "UPDATE_FAILED"))
    assert updated == "UPDATE_COMPLETE", f"alpha's update reached {updated!r}"
    return {"ids": ids, "bodies": deployed, "delete": _delete_one, "destroy": _destroy}


def _summaries(ctx, stack: str) -> list:
    out: list = []
    for page in ctx.client("cloudformation").get_paginator("list_stack_resources").paginate(
            StackName=stack):
        out.extend(page["StackResourceSummaries"])
    return out


def _listed(ctx, prefix: str, statuses) -> dict:
    out: dict = {}
    for page in ctx.client("cloudformation").get_paginator("list_stacks").paginate(
            StackStatusFilter=list(statuses)):
        for s in page["StackSummaries"]:
            if s["StackName"].startswith(prefix):
                out[s["StackName"]] = s
    return out


def _tally(summaries) -> dict:
    out: dict = {}
    for r in summaries:
        out[r["ResourceType"]] = out.get(r["ResourceType"], 0) + 1
    return out


def _declared(body: str) -> dict:
    """{ResourceType: count} from the template text, so no expectation is frozen."""
    out: dict = {}
    for res in json.loads(body)["Resources"].values():
        out[res["Type"]] = out.get(res["Type"], 0) + 1
    return out


def _rank(tallies: dict) -> list:
    """[(name, total, [(type, count) x <=3])] x <=3 -- count descending, ties by name ascending."""
    ranked = sorted(tallies.items(), key=lambda kv: (-sum(kv[1].values()), kv[0]))[:_TOP_STACKS]
    return [(name, sum(types.values()),
             sorted(types.items(), key=lambda tc: (-tc[1], tc[0]))[:_TOP_TYPES])
            for name, types in ranked]


def _placeholders(ranked: list) -> dict:
    """The nine answer values (name, count, top types for three stacks), keyed by position."""
    vals: dict = {}
    for i, (name, total, types) in enumerate(ranked, 1):
        vals[f"Stack{i}Name"] = name
        vals[f"Stack{i}Count"] = str(total)
        vals[f"Stack{i}TopTypes"] = "; ".join(f"{t}: {c}" for t, c in types)
    return vals


def _pre_invoke(ctx, prefix: str) -> dict:
    """Derive the expected answer from live state: list, tally, rank, emit."""
    tallies = {name: _tally(_summaries(ctx, name)) for name in _listed(ctx, prefix, _ACTIVE)}
    return _placeholders(_rank(tallies))


def _solve(ctx, prefix: str) -> tuple:
    """Run the fixed call sequence; return (ranked answer, the ops it fired, in order)."""
    cfn = ctx.client("cloudformation")
    fired: list = []

    def op(name: str) -> None:
        if ("cloudformation", name) not in fired:
            fired.append(("cloudformation", name))

    stacks: list = []
    token = None
    while True:
        op("ListStacks[StackStatusFilter=CREATE_COMPLETE,UPDATE_COMPLETE]")
        page = cfn.list_stacks(StackStatusFilter=list(_ACTIVE), **({"NextToken": token} if token else {}))
        stacks += [s["StackName"] for s in page["StackSummaries"] if s["StackName"].startswith(prefix)]
        token = page.get("NextToken")
        if not token:
            break
    tallies: dict = {}
    for name in stacks:
        types: dict = {}
        token = None
        while True:
            op("ListStackResources")
            page = cfn.list_stack_resources(StackName=name, **({"NextToken": token} if token else {}))
            for r in page["StackResourceSummaries"]:
                types[r["ResourceType"]] = types.get(r["ResourceType"], 0) + 1
            token = page.get("NextToken")
            if not token:
                break
        tallies[name] = types
    return _rank(tallies), tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

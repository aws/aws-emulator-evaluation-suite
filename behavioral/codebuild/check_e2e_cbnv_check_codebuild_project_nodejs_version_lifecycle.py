"""e2e-cbnv-check-codebuild-project-nodejs-version-lifecycle."""

from __future__ import annotations

import contextlib
import json
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-cbnv-check-codebuild-project-nodejs-version-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: The subject service only; CloudFormation and IAM are infrastructure.
SERVICES = ["codebuild"]

#: No pre/post-invoke phases: the stack seeds nothing and the solve is read-only.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cbnv-project" / "template.json"

#: The stack poll budget, in seconds: a CFN create plus a delete.
_STACK_DEADLINE_S = 600


class _Trajectory:
    """The fixed SDK call sequence that answers the question: one BatchGetProjects.

    The nodejs version is still derived live in `_solve` from the buildspec bytes read.
    """

    OPS = (
        ("codebuild", "BatchGetProjects[names=1,select=projects[0].source.buildspec]"),
    )

    #: The equivalent CLI argv; never executed.
    UPSTREAM_ARGV = (
        "aws", "codebuild", "batch-get-projects", "--names", "$PROJECT_NAME", "--region", "$REGION",
        "--query", "projects[0].source.buildspec", "--output", "text",
    )


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:e2e", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deploy the project stack, answer "which Node.js version" (24) from its stored buildspec,
    show the read-only solve moved nothing and started no build, then destroy the stack.
    """
    trajectory = _Trajectory
    project = ctx.unique_name("sim2real-cbnv-e2e-")
    declared = json.loads(TEMPLATE.read_text())["Resources"]["BuildProject"]["Properties"]

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx, project)
        assert est["outputs"].get("ProjectName") == project, (
            f"the stack's ProjectName output is {est['outputs'].get('ProjectName')!r}, expected "
            f"{project!r}"
        )
        got = ctx.client("codebuild").batch_get_projects(names=[project])
        assert [p["name"] for p in got["projects"]] == [project], (
            f"the deployed stack holds projects {[p['name'] for p in got['projects']]!r}, "
            f"projectsNotFound={got['projectsNotFound']!r}"
        )
        proj = got["projects"][0]
        assert proj["source"]["type"] == "NO_SOURCE", f"deployed source {proj['source']!r}"
        assert proj["source"]["buildspec"] == declared["Source"]["BuildSpec"], (
            f"CloudFormation stored buildspec {proj['source']['buildspec']!r}, the template "
            f"declares {declared['Source']['BuildSpec']!r}"
        )
        env = proj["environment"]
        assert (env["type"], env["image"], env["computeType"]) == (
            declared["Environment"]["Type"], declared["Environment"]["Image"],
            declared["Environment"]["ComputeType"]), (
            f"the deployed environment is {env!r}, the template declares {declared['Environment']!r}"
        )
        assert ":role/sim2real/" in proj["serviceRole"], (
            f"the project's serviceRole {proj['serviceRole']!r} is not the stack's /sim2real/ role"
        )

    with j.phase("solve"):
        snapshot = _snapshot(ctx, project)
        answer, fired = _solve(ctx, project)
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert answer == est["outputs"].get("NodeVersion"), (
            f"the trajectory derived nodejs {answer!r}; the stack's NodeVersion output is "
            f"{est['outputs'].get('NodeVersion')!r}"
        )
        template_answer = str(json.loads(declared["Source"]["BuildSpec"])
                              ["phases"]["install"]["runtime-versions"]["nodejs"])
        assert answer == template_answer == "24", (
            f"the trajectory derived {answer!r}, the template declares {template_answer!r}, "
            f"expected '24'"
        )

    with j.phase("cleanup"):
        # A read-only solve must mutate nothing and run nothing.
        after = _snapshot(ctx, project)
        assert after == snapshot, (
            f"the project moved across a READ-ONLY solve: {snapshot!r} -> {after!r}"
        )
        builds = ctx.client("codebuild").list_builds_for_project(projectName=project)["ids"]
        assert builds == [], f"a read-only solve left builds behind: {builds!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted through CloudFormation by stack name, not through CodeBuild.
        code, message = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert (code, message) == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r}: {message!r}) -- the delete did not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Names the failing phase in the single verdict a check records."""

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


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; a success fails the check."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx, project: str) -> dict:
    """Create the stack, registering its delete BEFORE the create; return its outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-cbnv-e2e-stk-")
    state = {"deleted": None}

    def _delete() -> int:
        """Delete the stack once; later calls return the first result."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: same body, never raises, reports a leak on stderr."""
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {stack} delete raised {type(exc).__name__}: {exc}"
                ) from exc
            return
        if rc != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "ProjectName", "ParameterValue": project}],
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "outputs": outs, "destroy": _delete}


def _snapshot(ctx, project: str) -> tuple:
    """What a write to the project would move: its source and its lastModified stamp."""
    proj = ctx.client("codebuild").batch_get_projects(names=[project])["projects"][0]
    return (proj["source"].get("buildspec"), proj["lastModified"].isoformat())


def _solve(ctx, project: str) -> tuple[str, tuple]:
    """Run the call sequence; return (the nodejs version parsed from the buildspec, the ops fired)."""
    fired: list[tuple[str, str]] = []
    fired.append(("codebuild", "BatchGetProjects[names=1,select=projects[0].source.buildspec]"))
    resp = ctx.client("codebuild").batch_get_projects(names=[project])
    assert resp["projects"], f"BatchGetProjects found nothing for {project!r}: {resp['projectsNotFound']!r}"
    buildspec = resp["projects"][0]["source"]["buildspec"]
    version = json.loads(buildspec)["phases"]["install"]["runtime-versions"]["nodejs"]
    return str(version), tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

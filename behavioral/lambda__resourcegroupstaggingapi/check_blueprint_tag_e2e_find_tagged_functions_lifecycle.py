"""blueprint-tag-e2e-find-tagged-functions-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "blueprint-tag-e2e-find-tagged-functions-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: Subject services only; CloudFormation and IAM are infrastructure.
SERVICES = ["lambda", "resourcegroupstaggingapi"]

#: No separate setup phase: the tag is a property of the function, so it lands in `deploy`.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "blueprint-tagged-functions" / "template.json"

#: Bound for stack create and delete.
_STACK_DEADLINE_S = 600.0

#: The tagging index trails a write by a few seconds; two minutes is the bound.
_INDEX_DEADLINE_S = 120.0

#: The tag pair the template puts on the tagged function.
_KEY = "lambda-console:blueprint"
_VALUE = "true"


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
    """CloudFormation deploys a tagged and an untagged function with system tags; the Tagging API
    finds only the tagged one, untagging drops it while system tags stay, and destroy is clean.
    """
    trajectory = _Trajectory
    lam = ctx.client("lambda")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        assert est["tagged_arn"] and est["plain_arn"], f"the stack must publish both ARNs; got {est!r}"
        tagged = lam.list_tags(Resource=est["tagged_arn"])["Tags"]
        plain = lam.list_tags(Resource=est["plain_arn"])["Tags"]
        assert tagged.get(_KEY) == _VALUE, (
            f"the template's Tags list must surface on the function as {_KEY!r}={_VALUE!r}; "
            f"ListTags gives {tagged!r}"
        )
        assert _KEY not in plain, f"the untagged sibling must not carry {_KEY!r}; got {plain!r}"
        for label, got, logical in (("tagged", tagged, "TaggedFunction"), ("plain", plain, "PlainFunction")):
            system = {k: v for k, v in got.items() if k.startswith("aws:cloudformation:")}
            assert sorted(system) == sorted(trajectory.CFN_SYSTEM_TAG_KEYS), (
                f"CloudFormation must add exactly its three system tags to the {label} function; "
                f"got {sorted(system)!r}"
            )
            assert system["aws:cloudformation:stack-name"] == est["stack"], (
                f"the {label} function's stack-name tag must name the deployed stack; got {system!r}"
            )
            assert system["aws:cloudformation:logical-id"] == logical, (
                f"the {label} function's logical-id tag must be {logical!r}; got {system!r}"
            )
        user = {k: v for k, v in tagged.items() if not k.startswith("aws:")}
        assert user == {_KEY: _VALUE}, f"the tagged function's user tags must be exactly the one pair; got {user!r}"

    with j.phase("solve"):
        answer, fired = _solve(ctx, (ctx.region,), est)
        # The fired operations must be exactly the frozen sequence: nothing outside it was needed.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        # The derivation stays live: the names are computed from the ARNs the index returned.
        assert answer["ours"] == [est["tagged_name"]], (
            f"of the two deployed functions the trajectory must name only {est['tagged_name']!r}; it "
            f"named {answer['ours']!r}"
        )
        assert answer["tags"].get(_KEY) == _VALUE, (
            f"the mapping the answer came from must carry {_KEY!r}={_VALUE!r}; got {answer['tags']!r}"
        )
        assert answer["tags"].get("aws:cloudformation:logical-id") == "TaggedFunction", (
            f"GetResources must return the system tags alongside the user tag; got {answer['tags']!r}"
        )

    with j.phase("cleanup"):
        # Not needed for destroy (CloudFormation deletes a function whatever its tags); the reverse
        # transition is its own claim, and the system tags, which no caller can remove, stay.
        lam.untag_resource(Resource=est["tagged_arn"], TagKeys=[_KEY])
        left = lam.list_tags(Resource=est["tagged_arn"])["Tags"]
        assert _KEY not in left, f"UntagResource must remove {_KEY!r}; ListTags still gives {left!r}"
        assert sorted(k for k in left if k.startswith("aws:cloudformation:")) == sorted(
            trajectory.CFN_SYSTEM_TAG_KEYS), f"the system tags must survive the untag; got {left!r}"
        _poll(lambda: est["tagged_arn"] in _blueprint_query(ctx, ctx.region), lambda present: not present,
              timeout_s=_INDEX_DEADLINE_S, description=f"{est['tagged_arn']} leaves the key query")
        again, _ = _solve(ctx, (ctx.region,), est, await_tagged=False)
        assert again["ours"] == [], f"after the untag the trajectory must name nothing of ours; got {again['ours']!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        code, msg = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r}; it "
            f"answered {code!r}"
        )
        expected = f"Stack with id {est['stack']} does not exist"
        assert msg == expected, f"expected the exact ValidationError message {expected!r}, got {msg!r}"
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== helpers (self-contained) =====
# The fixed call sequence, as SDK operations; the CLI argv is kept for reference only. Which
# functions carry the key, and the names cut from their ARNs, are computed at run time.
class _Trajectory:
    #: One read per allowed region.
    OPS = (("resource-groups-tagging-api", "GetResources"),)

    UPSTREAM_ARGV = (
        ("aws", "resourcegroupstaggingapi", "get-resources", "--region", "$R",
         "--tag-filters", "Key=lambda-console:blueprint",
         "--resource-type-filters", "lambda:function",
         "--query", "ResourceTagMappingList[].ResourceARN", "--output", "text"),
        ("sed", "s/.*:function://"),
    )

    #: The system tags CloudFormation adds to every taggable resource it creates.
    CFN_SYSTEM_TAG_KEYS = (
        "aws:cloudformation:logical-id",
        "aws:cloudformation:stack-id",
        "aws:cloudformation:stack-name",
    )


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution in a single verdict: the phase name rides in the exception message, and an
    AssertionError stays an AssertionError while other errors keep their original text."""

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


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy(ctx) -> dict:
    """Apply the template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2ebp-")
    tagged_name = ctx.unique_name("sim2real-scn-e2ebp-tagged-")
    plain_name = ctx.unique_name("sim2real-scn-e2ebp-plain-")
    state = {"deleted": None}

    def _delete() -> int:
        """Delete the stack once; later calls return the first result."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """Cleanup net: a stack left behind raises, so the leak is reported."""
        if _delete() != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_IAM"],
        Parameters=[
            {"ParameterKey": "TaggedFunctionName", "ParameterValue": tagged_name},
            {"ParameterKey": "PlainFunctionName", "ParameterValue": plain_name},
        ],
    )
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
    assert outs.get("TaggedFunctionName") == tagged_name, (
        f"the stack must publish the tagged function's name {tagged_name!r}; outputs are {outs!r}"
    )
    return {"stack": stack, "tagged_name": tagged_name, "tagged_arn": outs.get("TaggedFunctionArn", ""),
            "plain_arn": outs.get("PlainFunctionArn", ""), "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _blueprint_query(ctx, region: str) -> dict[str, dict[str, str]]:
    """The key query, every page, as {ARN: {key: value}} (the account is shared)."""
    rgt = ctx.client("resourcegroupstaggingapi", region=region)
    out: dict[str, dict[str, str]] = {}
    token = ""
    while True:
        page = rgt.get_resources(TagFilters=[{"Key": _KEY}], ResourceTypeFilters=["lambda:function"],
                                 **({"PaginationToken": token} if token else {}))
        for m in page["ResourceTagMappingList"]:
            out[m["ResourceARN"]] = {t["Key"]: t["Value"] for t in m.get("Tags") or []}
        token = page.get("PaginationToken") or ""
        if not token:
            return out


def _solve(ctx, regions: tuple[str, ...], est: dict, *, await_tagged: bool = True) -> tuple[dict, tuple]:
    """Replay the fixed call sequence over the allowed regions; return (the answer, the ops it fired).
    The account is shared, so `ours` restricts the answer to this stack's functions; `await_tagged`
    polls for the tagged function so index lag cannot produce a false empty answer."""
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    deployed = {est["tagged_arn"], est["plain_arn"]}
    names: list[str] = []
    ours: list[str] = []
    tags_: dict[str, str] = {}
    for region in regions:
        op("resource-groups-tagging-api", "GetResources")
        if await_tagged:
            found = _poll(lambda r=region: _blueprint_query(ctx, r),
                          lambda got: est["tagged_arn"] in got, timeout_s=_INDEX_DEADLINE_S,
                          description=f"{est['tagged_arn']} indexed under {_KEY!r}")
        else:
            found = _blueprint_query(ctx, region)
        names += [arn.split(":function:", 1)[1] for arn in found]
        tags_.update(found.get(est["tagged_arn"], {}))
        ours += [arn.split(":function:", 1)[1] for arn in set(found) & deployed]
    return {"names": names, "ours": sorted(ours), "tags": tags_}, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

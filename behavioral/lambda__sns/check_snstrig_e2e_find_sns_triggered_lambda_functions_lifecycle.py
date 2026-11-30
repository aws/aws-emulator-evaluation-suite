"""snstrig-e2e-find-sns-triggered-lambda-functions-lifecycle."""

from __future__ import annotations

import contextlib
import json
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snstrig-e2e-find-sns-triggered-lambda-functions-lifecycle"

#: Deploy + e2e + lifecycle: the stack is created here rather than adopted, and the claim depends on
#: CloudFormation-created resources going through a full create / read / destroy lifecycle.
GROUP = "deploy-e2e-lifecycle"

#: The SUBJECT services only. CloudFormation and IAM are infrastructure of the replay.
SERVICES = ["lambda", "sns"]

#: Execution order as a literal, entered through `with` blocks. FOUR phases: no separate `setup`
#: phase, because the subscriptions and grants are themselves template resources created in
#: `deploy`; no pre/post-invoke phase, because this is read-only introspection with nothing to
#: reset or restore.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "sns-triggered-functions" / "template.json"

#: The declared wait. A deadline over 300 s is what lifts the suite's per-check budget; the stack
#: itself (one role, three inline functions, two topics) typically settles in one to two minutes.
_STACK_DEADLINE_S = 600.0


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:e2e",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Deploy an SNS-triggered Lambda estate, derive which functions SNS triggers, undo one, tear down.

    Each phase depends on the one before: deployed subscriptions and grants read back correctly,
    one listing answers the question with the drain hook filtered, and removing a trigger empties the answer while the grant survives.
    """
    trajectory = _Trajectory
    tok = ctx.unique_name("sim2real-scn-snstrig-e2e-")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx, tok)
        missing = [k for k in _OUTPUTS if not est.get(k)]
        assert not missing, f"the stack must publish every output; missing {missing!r} in {est!r}"
        sns, lam = ctx.client("sns"), ctx.client("lambda")
        for side in ("App", "Drain"):
            attrs = sns.get_subscription_attributes(
                SubscriptionArn=est[f"{side}SubscriptionArn"])["Attributes"]
            got = {k: attrs.get(k) for k in ("Protocol", "Endpoint", "TopicArn",
                                             "PendingConfirmation")}
            want = {"Protocol": "lambda", "Endpoint": est[f"{side}FunctionArn"],
                    "TopicArn": est[f"{side}TopicArn"], "PendingConfirmation": "false"}
            assert got == want, f"the deployed {side} subscription reads {got!r}, expected {want!r}"
            grants = _sns_grants(ctx, est[f"{side}FunctionName"])
            assert grants == [est[f"{side}TopicArn"]], (
                f"AWS::Lambda::Permission must surface as ONE sns.amazonaws.com statement scoped to "
                f"{est[f'{side}TopicArn']!r}; the {side} function's policy grants {grants!r}"
            )
        got = _absent(lambda: lam.get_policy(FunctionName=est["IdleFunctionName"]))
        want_err = ("ResourceNotFoundException", "The resource you requested does not exist.")
        assert got == want_err, (
            f"the untriggered function was granted nothing, so GetPolicy must refuse with the "
            f"specific not-found error; got {got!r}, expected {want_err!r}"
        )

    with j.phase("solve"):
        answer, unfiltered, fired = _solve(ctx, tok)
        # This sequence is GRADED: it was sufficient and nothing outside it was needed. Recording
        # each op as it fires is what makes that falsifiable.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        # The infrastructure filter is load-bearing: without it the answer has two functions.
        assert sorted(unfiltered) == sorted([est["AppFunctionName"], est["DrainFunctionName"]]), (
            f"before the Drain filter the lambda subscriptions must name both triggered functions; "
            f"they name {sorted(unfiltered)!r}"
        )
        want = {est["AppFunctionName"]: _topic_name(est["AppTopicArn"])}
        assert answer == want, f"the trajectory answered {answer!r}, expected {want!r}"
        assert est["IdleFunctionName"] not in unfiltered, (
            f"the untriggered function {est['IdleFunctionName']!r} must never appear"
        )

    with j.phase("cleanup"):
        # Not required to empty anything before destroy; it undoes the trigger out of band and
        # grades the reverse transition: the answer goes empty, the subscription is gone, and —
        # because the two halves of a trigger are independent records — the function's grant
        # survives. The destroy phase below then has to delete a stack one of whose resources no
        # longer exists.
        sns = ctx.client("sns")
        sns.unsubscribe(SubscriptionArn=est["AppSubscriptionArn"])
        got = _absent(lambda: sns.get_subscription_attributes(
            SubscriptionArn=est["AppSubscriptionArn"]))
        want_err = ("NotFound", "Subscription does not exist")
        assert got == want_err, (
            f"the unsubscribed trigger must be gone; got {got!r}, expected {want_err!r}"
        )
        answer, unfiltered, _fired = _solve(ctx, tok)
        assert answer == {}, f"with the trigger removed the answer must be empty; it is {answer!r}"
        assert unfiltered == {est["DrainFunctionName"]: _topic_name(est["DrainTopicArn"])}, (
            f"only the drain hook's subscription may remain; the listing names {unfiltered!r}"
        )
        grants = _sns_grants(ctx, est["AppFunctionName"])
        assert grants == [est["AppTopicArn"]], (
            f"Unsubscribe must not revoke the function's grant; it now grants {grants!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee, by stack NAME (the StackId form keeps
        # describing DELETE_COMPLETE resources), never against the owning data services.
        got = _absent(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        want_err = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert got == want_err, (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r}; "
            f"it answered {got!r}, expected {want_err!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained plumbing =====
_OUTPUTS = ("AppFunctionName", "AppFunctionArn", "AppTopicArn", "AppSubscriptionArn",
            "DrainFunctionName", "DrainFunctionArn", "DrainTopicArn", "DrainSubscriptionArn",
            "IdleFunctionName")


# Synthesised once, verified against real AWS, then frozen as SDK operations rather than CLI argv
# (argv would freeze the toolchain too). The DERIVATION — which subscriptions are lambda, which are
# infrastructure, which function each endpoint names — is NOT frozen: it is computed from what the
# API returns at run time.
class _Trajectory:
    #: The operations the trajectory issues, in first-issue order. `assert fired == trajectory.OPS`
    #: makes this a graded claim: one account-wide listing is SUFFICIENT to answer the question.
    OPS = (("sns", "ListSubscriptions"),)


def _solve(ctx, tok: str) -> tuple[dict, dict, tuple]:
    """Replay the trajectory: (application answer, every lambda trigger, the ops fired).

    Scoped to this replay's token because the account may hold other checks' subscriptions too;
    paginated because ListSubscriptions returns 100 per page.
    """
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("sns", "ListSubscriptions")
    subs = [s for page in ctx.client("sns").get_paginator("list_subscriptions").paginate()
            for s in page.get("Subscriptions") or []
            if s.get("Protocol") == "lambda" and tok in s.get("TopicArn", "")]
    unfiltered = {_function_name(s["Endpoint"]): _topic_name(s["TopicArn"]) for s in subs}
    answer = {_function_name(s["Endpoint"]): _topic_name(s["TopicArn"]) for s in subs
              if "Drain" not in s["TopicArn"] and "Drain" not in s["Endpoint"]}
    return answer, unfiltered, tuple(fired)


def _function_name(endpoint: str) -> str:
    """The function name out of a Lambda ARN, parsed by field (a qualifier is not part of it)."""
    parts = endpoint.split(":")
    assert len(parts) in (7, 8) and parts[2] == "lambda" and parts[5] == "function", (
        f"a lambda subscription endpoint must be a function ARN; got {endpoint!r}"
    )
    return parts[6]


def _topic_name(topic_arn: str) -> str:
    parts = topic_arn.split(":")
    assert len(parts) == 6 and parts[2] == "sns", f"not a topic ARN: {topic_arn!r}"
    return parts[5]


def _sns_grants(ctx, function: str) -> list[str]:
    """The SourceArns of every sns.amazonaws.com statement in the function's resource policy."""
    policy = json.loads(ctx.client("lambda").get_policy(FunctionName=function)["Policy"])
    return [s.get("Condition", {}).get("ArnLike", {}).get("AWS:SourceArn")
            for s in policy.get("Statement") or []
            if s.get("Principal") == {"Service": "sns.amazonaws.com"}]


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The phase name rides in the exception MESSAGE: the runner keeps only the last few traceback
    entries. An AssertionError stays an AssertionError (graded MISMATCH, everything else ERROR), and a
    non-assertion's original text is interpolated.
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
        """Printed from on_cleanup, so it survives a timeout — the one path with no attribution."""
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


def _absent(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy(ctx, tok: str) -> dict:
    """Apply the carved template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = tok
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net effect stays a real destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: same body as destroy; a failed delete raises (never swallowed)."""
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        Parameters=[
            {"ParameterKey": "AppFunctionName", "ParameterValue": f"{tok}-app-fn"},
            {"ParameterKey": "DrainFunctionName", "ParameterValue": f"{tok}-DrainECSHookFunction"},
            {"ParameterKey": "IdleFunctionName", "ParameterValue": f"{tok}-idle-fn"},
            {"ParameterKey": "AppTopicName", "ParameterValue": f"{tok}-app-topic"},
            {"ParameterKey": "DrainTopicName", "ParameterValue": f"{tok}-LifecycleHookDrainHookTopic"},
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
    return {"stack": stack, "destroy": _delete, **{k: outs.get(k, "") for k in _OUTPUTS}}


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

"""e2e-count-sns-topic-sqs-subscribers-lifecycle."""

from __future__ import annotations

import contextlib
import json
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-count-sns-topic-sqs-subscribers-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: The subject services only. CloudFormation is exercised as the deploy/destroy front-end, not as
#: what is under test.
SERVICES = ["sns", "sqs"]

#: Execution order. The scenario has no setup, pre-invoke or post-invoke step: it is read-only
#: introspection of the four resources the template declares.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "sns-sqs-fanout" / "template.json"

#: The stack poll budget, in seconds. An explicit >300 s deadline is what lifts the suite wrapper
#: past its 300 s default.
_STACK_DEADLINE_S = 600

#: The delivery wait for the deploy phase's functional probe, in seconds.
_DELIVERY_DEADLINE_S = 120


# ===== inlined estate: call sequence =====
# The fixed solve sequence: ONE paginated ListSubscriptions, with the count derived client-side by
# filtering on Protocol == "sqs". The filter is also narrowed to this stack's topic, so the expected
# number does not depend on other subscriptions in the account; the call is still the account-wide
# listing. Each entry is (service, operation), recorded the first time it is issued.

_TRAJ_OPS = (
    ("sns", "ListSubscriptions"),
)

#: Not executed: the scenario's CLI equivalent, kept for reference. Its region literal is quoted
#: verbatim; the check itself runs in ctx.region.
_TRAJ_UPSTREAM_ARGV = (
    "aws", "sns", "list-subscriptions", "--region", "us-west-2", "--output", "json",
    "|", "jq", '[.Subscriptions[] | select(.Protocol == "sqs")] | length',
)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "concern:e2e",
      "concern:eventing", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Deploy an SNS topic fanning out to two SQS queues, prove delivery, count its SQS subscribers
    from ListSubscriptions against the NUMSubscribers output, drain the queues, then destroy the
    stack and assert CloudFormation no longer describes it.
    """
    # Topic and queue names are account+region-global, so each gets a unique token.
    names = {
        "TopicName": ctx.unique_name("sim2real-scn-e2esub-t-"),
        "QueueName": ctx.unique_name("sim2real-scn-e2esub-q1-"),
        "SecondQueueName": ctx.unique_name("sim2real-scn-e2esub-q2-"),
    }

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx, names)
        outs = est["outputs"]
        topic = outs.get("Topic1Name", "")
        queues = {outs.get("QueueName", ""): outs.get("QueueUrl", ""),
                  outs.get("SecondQueueName", ""): outs.get("SecondQueueUrl", "")}
        assert topic.endswith(f":{names['TopicName']}"), (
            f"the stack's Topic1Name output is {topic!r}, expected an ARN ending in "
            f"{names['TopicName']!r}"
        )
        assert sorted(a.rsplit(":", 1)[-1] for a in queues) == sorted(
                [names["QueueName"], names["SecondQueueName"]]), (
            f"the stack's queue outputs are {sorted(queues)!r}, expected the two parameterised "
            f"queue names"
        )
        assert outs.get("NUMSubscribers") == "2", (
            f"the stack's NUMSubscribers output is {outs.get('NUMSubscribers')!r}, expected '2'"
        )
        # A stack can reach CREATE_COMPLETE with subscriptions that do not deliver (a missing or
        # wrong queue policy), so one publish must reach both queues.
        reached = _probe_delivery(ctx, topic, queues)
        assert sorted(reached) == sorted(queues), (
            f"one publish reached {sorted(reached)!r} within {_DELIVERY_DEADLINE_S}s, expected "
            f"both stack queues {sorted(queues)!r} -- the subscriptions are declared but not "
            f"functional"
        )
        for arn, env in reached.items():
            assert (env.get("Type"), env.get("TopicArn")) == ("Notification", topic), (
                f"{arn} received envelope Type={env.get('Type')!r} TopicArn={env.get('TopicArn')!r}"
            )

    with j.phase("solve"):
        answer, fired = _solve(ctx, topic)
        # The fixed call sequence is graded: this sequence was sufficient and nothing else was needed.
        assert fired == _TRAJ_OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_TRAJ_OPS!r}"
        )
        want = int(outs["NUMSubscribers"])
        assert answer["count"] == want, (
            f"the trajectory derived {answer['count']!r} SQS subscribers on the stack's topic, the "
            f"stack's NUMSubscribers export says {want}"
        )
        assert sorted(answer["endpoints"]) == sorted(queues), (
            f"the counted subscribers' endpoints are {sorted(answer['endpoints'])!r}, expected the "
            f"stack's queues {sorted(queues)!r}"
        )
        assert answer["topic_entries"] == want, (
            f"the listing holds {answer['topic_entries']!r} entries for the stack's topic, expected "
            f"{want} -- the stack declares no non-SQS subscriber, so the protocol filter must drop "
            f"nothing here"
        )
        assert all(arn.startswith(f"{topic}:") for arn in answer["subscription_arns"]), (
            f"the counted SubscriptionArns {answer['subscription_arns']!r} do not extend the "
            f"topic ARN {topic!r}"
        )

    with j.phase("cleanup"):
        # Deleting a queue discards its messages, so destroy does not need this; it clears late
        # copies the deploy-phase probe rounds can leave behind.
        ctx.on_cleanup(lambda: _drain_net(ctx, queues))  # net for phase 3
        left = _drain_all(ctx, queues)
        assert left == {url: 0 for url in queues.values()}, (
            f"cleanup left messages in the stack's queues: {left!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # A deleted stack no longer describes its resources. Pass the stack NAME -- the StackId
        # form keeps describing.
        code, code_msg = _absent(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r}) -- the delete did not release them"
        )
        want = f"Stack with id {est['stack']} does not exist"
        assert code_msg == want, (
            f"describing the deleted stack's resources said {code_msg!r}, expected {want!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Names the failing phase in the exception message, for an engine that records one verdict.

    An AssertionError stays an AssertionError; other errors keep their original text.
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
        """Printed from on_cleanup, so it survives a timeout -- the one path with no attribution."""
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
    """The error code fn() raises; a success fails the check -- for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response.get("Error", {}).get("Message", "")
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


def _deploy_estate(ctx, names: dict) -> dict:
    """Apply the template; register the delete BEFORE the create and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2esub-stk-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent: a repeat call returns the first delete's result."""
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
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in names.items()],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    # Poll for ANY terminal state, then assert on success: waiting only for CREATE_COMPLETE spends
    # the whole budget hiding the status that explains a failure.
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


def _receive(ctx, url: str, wait_s: int = 5) -> list[dict]:
    """One receive round; every message received is deleted."""
    sqs = ctx.client("sqs")
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=wait_s).get("Messages") or []
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return msgs


def _probe_delivery(ctx, topic: str, queues: dict) -> dict:
    """Publish a NEW message per round until ONE MessageId has reached every queue.

    Returns {queue_arn: envelope} for that message, or the partial map on timeout. A new publish
    per round, because a notification sent before a just-created queue policy is effective is
    dropped, never redelivered.
    """
    sns = ctx.client("sns")
    sent: set[str] = set()
    got: dict[str, dict[str, dict]] = {arn: {} for arn in queues}
    deadline = time.monotonic() + _DELIVERY_DEADLINE_S
    while time.monotonic() < deadline:
        sent.add(sns.publish(TopicArn=topic, Message=ctx.unique_name("sim2real-scn-probe-"))
                 ["MessageId"])
        for arn, url in queues.items():
            for m in _receive(ctx, url):
                env = json.loads(m["Body"])
                got[arn][env.get("MessageId")] = env
        common = set.intersection(*(set(v) for v in got.values())) & sent
        if common:
            mid = sorted(common)[0]
            return {arn: by_id[mid] for arn, by_id in got.items()}
    return {arn: next(iter(v.values())) for arn, v in got.items() if v}


def _depth(ctx, url: str) -> int:
    attrs = ctx.client("sqs").get_queue_attributes(
        QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages",
                                      "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
    return (int(attrs["ApproximateNumberOfMessages"])
            + int(attrs["ApproximateNumberOfMessagesNotVisible"]))


def _drain_all(ctx, queues: dict) -> dict:
    """Receive-and-delete until every queue reads empty; returns {url: remaining depth}.

    The depth is approximate on real AWS, so it is POLLED to zero across receive rounds rather than
    read once; a late copy from the probe rounds is simply drained by the next round.
    """
    def round_():
        for url in queues.values():
            _receive(ctx, url, wait_s=1)
        return {url: _depth(ctx, url) for url in queues.values()}

    try:
        return _poll(round_, lambda d: all(v == 0 for v in d.values()),
                     timeout_s=90.0, interval_s=2.0, description="the stack's queues drained")
    except AssertionError:
        return {url: _depth(ctx, url) for url in queues.values()}


def _drain_net(ctx, queues: dict) -> None:
    """The on_cleanup slot for phase 3: never raises. NonExistentQueue after phase 4 is not a leak."""
    try:
        _drain_all(ctx, queues)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NonExistentQueue" not in str(exc):
            raise RuntimeError(f"could not drain {sorted(queues.values())}: {exc}") from exc


def _solve(ctx, topic: str) -> tuple[dict, tuple]:
    """Replay the fixed call sequence and return (what it derived, the ops it fired).

    Returned rather than asserted here so every comparison is a GRADED assertion in run(). The
    derivation stays live on purpose: the count is computed from the listing read at run time.
    """
    sns = ctx.client("sns")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        """Record each op the FIRST time it is issued, so pagination does not move the sequence."""
        if (service, name) not in fired:
            fired.append((service, name))

    entries: list[dict] = []
    token = None
    while True:
        op("sns", "ListSubscriptions")
        page = sns.list_subscriptions(**({"NextToken": token} if token else {}))
        entries.extend(page.get("Subscriptions") or [])
        token = page.get("NextToken")
        if not token:
            break

    mine = [s for s in entries if s.get("TopicArn") == topic]
    counted = [s for s in mine if s.get("Protocol") == "sqs"]
    answer = {
        "count": len(counted),
        "endpoints": [s["Endpoint"] for s in counted],
        "subscription_arns": [s["SubscriptionArn"] for s in counted],
        "topic_entries": len(mine),
    }
    return answer, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

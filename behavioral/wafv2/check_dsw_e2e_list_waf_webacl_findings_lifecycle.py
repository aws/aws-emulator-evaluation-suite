"""dsw-e2e-list-waf-webacl-findings-lifecycle."""

from __future__ import annotations

import contextlib
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "dsw-e2e-list-waf-webacl-findings-lifecycle"
GROUP = "deploy-e2e-lifecycle"
SERVICES = ["wafv2"]

PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cfn-dsw-rate-limit-webacl" / "template.json"


class _Trajectory:
    """The solve sequence as SDK operation names; UPSTREAM_ARGV is the equivalent CLI, not run."""

    #: The sequence the solve phase fires, in order.
    OPS = ("wafv2.ListWebACLs", "wafv2.GetWebACL")

    #: The CLI form reads `WebACLs[0]` positionally; the check selects its own WebACL by name
    #: because the account may hold others.
    UPSTREAM_ARGV = (
        ("aws", "wafv2", "list-web-acls", "--scope", "REGIONAL", "--region", "$REGION",
         "--query", "WebACLs[0].[Name,Id,ARN]", "--output", "text"),
        ("aws", "wafv2", "get-web-acl", "--scope", "REGIONAL", "--region", "$REGION",
         "--name", "$ACL_NAME", "--id", "$ACL_ID"),
    )


_STACK_DEADLINE_S = 600  # deploy and destroy are each polled to a terminal state within this


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """A CloudFormation-deployed WebACL is listed by ListWebACLs, GetWebACL agrees with the stack
    outputs, reads leave LockToken and rules unchanged, and deleting the stack releases it.
    """
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        out = est["outputs"]
        assert out.get("WebAclId") and out.get("WebAclArn"), (
            f"the stack must export the WebACL id and ARN, it exported {out!r}"
        )
        parts = out["WebAclArn"].split(":", 5)
        assert len(parts) == 6 and parts[0] == "arn" and parts[2] == "wafv2", (
            f"GetAtt Arn {out['WebAclArn']!r} is not a wafv2 ARN"
        )
        assert parts[3] == ctx.region and parts[4] == ctx.account, (
            f"GetAtt Arn region/account {parts[3]!r}/{parts[4]!r} must be the caller's "
            f"{ctx.region!r}/{ctx.account!r}"
        )
        assert parts[5] == f"regional/webacl/{est['name']}/{out['WebAclId']}", (
            f"GetAtt Arn resource part {parts[5]!r} must be "
            f"'regional/webacl/{est['name']}/{out['WebAclId']}'"
        )

    with j.phase("solve"):
        answer, _, before = _solve(ctx, est["name"])
        assert answer["listed"] == 1, (
            f"ListWebACLs must enumerate the deployed WebACL exactly once, it did {answer['listed']}"
        )
        want = {
            "default_action": out["WebAcldefaultAction"],
            "rule_name": out["RuleName"],
            "rule_priority": int(out["RulePriority"]),
            "rate_limit": int(out["RuleRateLimit"]),
            "id": out["WebAclId"],
            "arn": out["WebAclArn"],
        }
        got = {k: answer[k] for k in want}
        assert got == want, f"the derived answer {got!r} disagrees with the stack outputs {want!r}"
        assert answer["rule_count"] == 1, (
            f"the deployed WebACL must hold exactly the one rate rule, it holds {answer['rule_count']}"
        )
        assert answer["rule_action"] == {"Block": {}}, (
            f"the rate rule must BLOCK offending IPs, its action is {answer['rule_action']!r}"
        )
        assert answer["aggregate_key"] == "IP", (
            f"the rate rule must aggregate per IP, it aggregates by {answer['aggregate_key']!r}"
        )

    with j.phase("cleanup"):
        # The solve is read-only: any write would move the optimistic-lock token or the rule set.
        waf = ctx.client("wafv2")
        after = waf.get_web_acl(Name=est["name"], Scope="REGIONAL", Id=out["WebAclId"])
        assert after["LockToken"] == before["LockToken"], (
            f"the LockToken moved across a READ-ONLY solve: {before['LockToken']!r} -> "
            f"{after['LockToken']!r}"
        )
        assert after["WebACL"]["Rules"] == before["WebACL"]["Rules"], (
            f"the rule set changed across a read-only solve: {before['WebACL']['Rules']!r} -> "
            f"{after['WebACL']['Rules']!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee and BY NAME (the StackId form keeps
        # describing a deleted stack's resources), never through the owning service.
        code, message = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        want_err = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert (code, message) == want_err, (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {(code, message)!r}, want {want_err!r}) -- the delete did not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Attributes a failure to the step it occurred in, because the check reports one verdict."""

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


def _poll(probe, predicate, *, timeout_s=300.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check -- for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _solve(ctx, name: str) -> tuple[dict, tuple[str, ...], dict]:
    """ListWebACLs (paginated), select our WebACL by name, GetWebACL, and derive the answer.

    Returns the answer, the ops that fired, and the raw GetWebACL response.
    """
    waf = ctx.client("wafv2")
    fired: list[str] = []

    fired.append("wafv2.ListWebACLs")
    mine: list[dict] = []
    kwargs = {"Scope": "REGIONAL", "Limit": 100}
    while True:
        resp = waf.list_web_acls(**kwargs)
        mine.extend(a for a in resp.get("WebACLs") or [] if a["Name"] == name)
        if not resp.get("NextMarker"):
            break
        kwargs["NextMarker"] = resp["NextMarker"]
    assert mine, f"ListWebACLs does not enumerate the deployed WebACL {name!r}"
    summary = mine[0]

    fired.append("wafv2.GetWebACL")
    got = waf.get_web_acl(Name=summary["Name"], Scope="REGIONAL", Id=summary["Id"])
    acl = got["WebACL"]
    rules = acl.get("Rules") or []
    rule = rules[0] if rules else {}
    rbs = (rule.get("Statement") or {}).get("RateBasedStatement") or {}
    answer = {
        "listed": len(mine),
        "default_action": next(iter(acl["DefaultAction"])).lower(),
        "rule_count": len(rules),
        "rule_name": rule.get("Name"),
        "rule_priority": rule.get("Priority"),
        "rate_limit": rbs.get("Limit"),
        "aggregate_key": rbs.get("AggregateKeyType"),
        "rule_action": rule.get("Action"),
        "id": summary["Id"],
        "arn": summary["ARN"],
    }
    return answer, tuple(fired), got


def _deploy_estate(ctx) -> dict:
    """Create the stack, registering its delete before the create; return its outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-dsw-e2e-")
    name = ctx.unique_name("sim2real-dsw-acl-")
    state = {"deleted": None}

    def _delete() -> int:
        """Deletes once and remembers the result, so repeated calls return the same verdict."""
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
        Parameters=[{"ParameterKey": "WebAclName", "ParameterValue": name}],
        Tags=[{"Key": "sim2real", "Value": "dsw-waf"}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "name": name, "outputs": outs, "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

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

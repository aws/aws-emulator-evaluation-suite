"""e2e-connect-create-customer-profiles-lifecycle."""

from __future__ import annotations

import contextlib
import hashlib
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-connect-create-customer-profiles-lifecycle"

#: A deployed estate driven through its whole data-plane lifecycle, not just created.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only. cloudformation is exercised hard, but as INFRASTRUCTURE of the
#: replay — the deploy/destroy front end — not as what is under test.
SERVICES = ["customer-profiles"]

#: Six phases, not seven: a freshly deployed domain is already empty, so there is nothing for a
#: `setup` phase to seed before `pre_invoke` seeds its own residue.
#:
#: A literal tuple rather than a dispatch table, so every phase name below is a plain string a
#: reader (and the destroy-before-apply ordering this check depends on) can find by grep.
PHASES = ("deploy", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "customer-profiles-domain" / "template.json"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:deploy", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """Deploy a Customer Profiles domain, then drive it through seed, solve, restore, sweep and
    destroy: a reset scoped to the accounts it targets, a solve that searches before creating so
    it never duplicates a profile, and a destroy CloudFormation confirms released.
    """
    # Bound as a NAMESPACE and read below, never a frozen value passed around.
    trajectory = _Trajectory

    cp = ctx.client("customer-profiles")
    token = ctx.unique_name("sim2real-scn-cp-e2e-")
    account_1 = _synthetic_account(token, "id1")
    account_2 = _synthetic_account(token, "id2")
    # The BYSTANDER is a third account the task's own reset is not scoped to. It separates the
    # task-level restore (post_invoke) from the estate-level sweep (cleanup); without it those two
    # phases would grade the same thing.
    bystander = _synthetic_account(token, "bystander")
    assert len({account_1, account_2, bystander}) == 3, (
        f"the derived account numbers collided: {sorted([account_1, account_2, bystander])!r}"
    )

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        domain = est["domain"]
        assert domain, f"the stack produced no ProfilesDomainName output: {est!r}"
        described = cp.get_domain(DomainName=domain)
        assert described["DefaultExpirationDays"] == 366, (
            f"the deployed domain reports DefaultExpirationDays "
            f"{described['DefaultExpirationDays']!r}, the template declares 366"
        )
        assert described["Stats"]["ProfileCount"] == 0, (
            f"a freshly deployed domain already reports ProfileCount "
            f"{described['Stats']['ProfileCount']!r}"
        )

    with j.phase("pre_invoke"):
        # Delete every profile for the two TARGET account numbers, paginated over NextToken,
        # leaving the domain itself intact. Residue is seeded first, so the reset has something to
        # converge FROM — a reset run against an already-clean domain grades nothing.
        for _ in range(2):
            cp.create_profile(DomainName=domain, AccountNumber=account_1)
        cp.create_profile(DomainName=domain, AccountNumber=account_2)
        bystander_id = cp.create_profile(DomainName=domain, AccountNumber=bystander)["ProfileId"]
        _poll(
            lambda: (len(_search(cp, domain, account_1)), len(_search(cp, domain, account_2)),
                     len(_search(cp, domain, bystander))),
            lambda got: got == (2, 1, 1),
            description="the seeded residue is indexed",
        )

        first = _reset(cp, domain, (account_1, account_2))
        second = _reset(cp, domain, (account_1, account_2))
        assert second == first == (0, 0), (
            f"the reset is not idempotent or did not converge: first pass left {first!r}, second "
            f"left {second!r}, expected (0, 0) both times"
        )
        survivors = _search(cp, domain, bystander)
        assert [i["ProfileId"] for i in survivors] == [bystander_id], (
            f"the reset deleted the bystander profile for {bystander!r}: it now reports "
            f"{survivors!r}. The reset is scoped to the two TARGET accounts and must not touch "
            f"anything else in the domain"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, domain, (account_1, account_2), trajectory)
        # The fixed op sequence below is GRADED, not decorative.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert sorted(answer) == sorted([account_1, account_2]), (
            f"the trajectory created profiles for {sorted(answer)!r}, expected "
            f"{sorted([account_1, account_2])!r}"
        )
        # EXACTLY one profile per account, not at-least-one — CreateProfile is not idempotent on
        # AccountNumber, so a trajectory that skipped the search would produce two and still look
        # like it worked.
        for account in (account_1, account_2):
            found = _poll(
                lambda a=account: _search(cp, domain, a),
                lambda got: len(got) == 1,
                description=f"exactly one profile for {account}",
            )
            assert len(found) == 1, (
                f"account {account!r} has {len(found)} profiles after solve: "
                f"{[i['ProfileId'] for i in found]!r}, expected exactly 1"
            )
            assert found[0]["AccountNumber"] == account, (
                f"the profile found for {account!r} reports AccountNumber "
                f"{found[0]['AccountNumber']!r}"
            )

    with j.phase("post_invoke"):
        # The GRADED call is here, on the happy path: a defect found only by an on_cleanup net can
        # never fail the check, because run_cleanups discards the exception before anything else
        # sees it.
        assert _reset(cp, domain, (account_1, account_2)) == (0, 0), (
            "post_invoke did not remove the profiles solve created"
        )
        for account in (account_1, account_2):
            left = _search(cp, domain, account)
            assert left == [], (
                f"account {account!r} still resolves to {left!r} after post_invoke — the restore is "
                f"not observable"
            )
        still = _search(cp, domain, bystander)
        assert [i["ProfileId"] for i in still] == [bystander_id], (
            f"post_invoke reached beyond its two target accounts and removed the bystander: "
            f"{still!r}"
        )

    with j.phase("cleanup"):
        # COSMETIC, and measured so: DeleteDomain succeeds with profiles still in the domain (real
        # AWS returned {"Message": "Deleted"} on a domain holding three), so this phase does NOT
        # gate destroy. What this phase DOES do that post_invoke cannot is reach the bystander: the
        # estate-level sweep is scoped to the whole domain, the task-level reset to two accounts.
        assert _reset(cp, domain, (bystander,)) == (0,), (
            "the estate-level cleanup did not remove the residue outside the two target accounts"
        )
        assert _search(cp, domain, bystander) == [], (
            f"the bystander profile for {bystander!r} survived cleanup"
        )
        assert cp.get_domain(DomainName=domain)["DomainName"] == domain, (
            "cleanup removed the domain itself, which must stay intact for destroy"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee, never the data service's. A deleted
        # stack no longer describes its resources, and that IS what "the stack was destroyed"
        # means; absence through the owning service is not promptly assertable.
        code, message = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r}) — the delete did not release them"
        )
        assert message == f"Stack with id {est['stack']} does not exist", (
            f"DescribeStackResources on the deleted stack {est['stack']!r} answered {message!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== helpers =====
# A sequence synthesised live at run time could not be graded: it is non-deterministic, so there
# is nothing fixed to compare it against. This one is fixed instead, and recorded as SDK operation
# names rather than CLI argv, because the equivalent `aws customer-profiles create-profile` command
# emits different bytes across CLI versions, which would move the expected outcome along with it.
class _Trajectory:
    """Namespace for the fixed solve sequence; read as `trajectory.<NAME>` in run()."""

    #: The ops this trajectory issues, first occurrence only, in order. The check records what it
    #: actually fires and compares, so the claim is that this sequence is SUFFICIENT and nothing
    #: outside it is needed.
    OPS = (
        ("customer-profiles", "SearchProfiles"),
        ("customer-profiles", "CreateProfile"),
    )

    #: The predefined search key that indexes the top-level AccountNumber field. Frozen because it
    #: is a NAME the API defines, not a value a run derives. The field's own name, "AccountNumber",
    #: raises ResourceNotFoundException here instead.
    ACCOUNT_SEARCH_KEY = "_account"


def _synthetic_account(token: str, salt: str) -> str:
    """A synthetic 12-digit account number derived from this run's token.

    Derived, never a fixed literal: a literal 12-digit id in a corpus check is both a physical name
    that collides across leases and a credential-shaped string. The leading 7 keeps it outside the
    real-account space.
    """
    digest = hashlib.sha256((token + salt).encode()).hexdigest()
    return "7" + f"{int(digest[:16], 16) % 10 ** 11:011d}"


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


def _poll(probe, predicate, *, timeout_s=90.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; a success fails the check — for an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _search(cp, domain: str, account: str) -> list[dict]:
    """Every profile for one account number, hand-rolled over NextToken.

    can_paginate("search_profiles") is False on this client, so `get_paginator` raises
    OperationNotPageableError — "always paginate" has to mean the manual loop here. The bound stops
    an emulator that returns the same NextToken forever from spinning the phase out.
    """
    items: list[dict] = []
    token = None
    for _ in range(50):
        kwargs = {"DomainName": domain, "KeyName": "_account", "Values": [account],
                  "MaxResults": 20}
        if token:
            kwargs["NextToken"] = token
        resp = cp.search_profiles(**kwargs)
        items.extend(resp.get("Items") or [])
        token = resp.get("NextToken")
        if not token:
            return items
    raise AssertionError(f"the SearchProfiles NextToken walk did not terminate: {len(items)} items")


def _reset(cp, domain: str, accounts: tuple[str, ...]) -> tuple[int, ...]:
    """Delete every profile for each named account, and nothing else.

    Returns the profile count remaining per account, so the caller can grade convergence.
    """
    for account in accounts:
        for item in _search(cp, domain, account):
            try:
                cp.delete_profile(DomainName=domain, ProfileId=item["ProfileId"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
    return _poll(
        lambda: tuple(len(_search(cp, domain, a)) for a in accounts),
        lambda got: all(n == 0 for n in got),
        description=f"the reset drained {list(accounts)!r}",
    )


def _solve(ctx, domain: str, accounts: tuple[str, ...], trajectory) -> tuple[list[str], tuple]:
    """Replay the fixed op sequence; return (accounts it created a profile for, ops it fired).

    Returned rather than asserted here, so the comparison against `trajectory.OPS` is a GRADED
    assertion in run(): a helper-side assert cannot fail the check.

    The search-before-create branch stays live on purpose. It is the task's whole difficulty, and
    freezing its outcome would let this pass against an emulator whose SearchProfiles returned rows
    that were never written.
    """
    cp = ctx.client("customer-profiles")
    created: list[str] = []
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    for account in accounts:
        op("customer-profiles", "SearchProfiles")
        existing = cp.search_profiles(
            DomainName=domain, KeyName=trajectory.ACCOUNT_SEARCH_KEY, Values=[account],
            MaxResults=20,
        ).get("Items") or []
        if existing:
            continue
        op("customer-profiles", "CreateProfile")
        profile_id = cp.create_profile(DomainName=domain, AccountNumber=account)["ProfileId"]
        assert profile_id, f"CreateProfile for {account!r} returned an empty ProfileId"
        created.append(account)
    return created, tuple(fired)


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create; return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-cp-e2e-")
    domain = ctx.unique_name("sim2real-scn-cp-dom-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the teardown net below is a real destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=300.0, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: same body as destroy; a failed delete raises (RF-H3)."""
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE in teardown"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "DomainName", "ParameterValue": domain}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    # Poll for ANY terminal state, then assert on success. Waiting only for CREATE_COMPLETE means a
    # ROLLBACK_COMPLETE stack spins the whole timeout and then reports a timeout instead of the
    # status that explains it.
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=300.0, interval_s=5.0, description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "domain": outs.get("ProfilesDomainName", ""), "destroy": _delete}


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

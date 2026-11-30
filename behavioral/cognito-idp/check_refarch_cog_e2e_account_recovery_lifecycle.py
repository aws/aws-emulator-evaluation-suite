"""refarch-cog-e2e-account-recovery-lifecycle."""

from __future__ import annotations

import contextlib
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "refarch-cog-e2e-account-recovery-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: CloudFormation only provisions the estate; Cognito is the service under test.
SERVICES = ["cognito-idp"]

#: Read-only audit: nothing is seeded and there is no pre/post-invoke mutation to restore.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cognito_api_lambda_user_pool" / "template.json"

_PASSWORD = "Sim2Real!Recovery9x"


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:deploy", "concern:e2e", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A CloudFormation-deployed phone-first pool with no SmsConfiguration is audited, ForgotPassword
    then confirms recovery falls back to EMAIL, cleanup restores zero clients/users, and destroy
    removes the stack and pool."""
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        assert est["pool_id"], f"the stack produced no UserPoolId output: {est!r}"
        pool = ctx.client("cognito-idp").describe_user_pool(UserPoolId=est["pool_id"])["UserPool"]
        assert pool["Id"] == est["pool_id"], (
            f"the pool reports id {pool['Id']!r}, the stack output was {est['pool_id']!r}"
        )
        assert pool["Name"] == est["pool_name"], (
            f"the pool reports name {pool['Name']!r}, the stack output was {est['pool_name']!r}"
        )
        # The missing SmsConfiguration is the audited fault; it must survive provisioning.
        assert "SmsConfiguration" not in pool, (
            f"the deployed pool must carry NO SmsConfiguration -- that omission IS the fault under "
            f"audit; the pool carries {pool.get('SmsConfiguration')!r}"
        )

    with j.phase("solve"):
        made = _Made(ctx, est["pool_id"])
        ctx.on_cleanup(made.drop_all)  # net for phase 3, registered BEFORE anything is created
        answer, fired = _solve(ctx, est, made)
        assert answer["top_priority_mechanism"] == "verified_phone_number", (
            f"the pool's priority-1 recovery mechanism should be the phone one; got "
            f"{answer['top_priority_mechanism']!r}"
        )
        assert answer["sms_configuration_present"] is False, (
            "the pool must have no SmsConfiguration"
        )
        assert answer["phone_auto_verified"] is False, (
            "phone_number must not be auto-verified, or the priority-1 mechanism would be reachable"
        )
        assert answer["admin_create_user_only"] is True, (
            "self sign-up must be disabled, which is why no user can self-register a phone number"
        )
        assert answer["app_client_count"] == 0, (
            f"the audited pool has zero app clients, which is why the audit cannot exercise "
            f"the flow at all; the deployed pool reported {answer['app_client_count']}"
        )
        assert answer["reachable_mechanisms"] == ("verified_email",), (
            f"with no SmsConfiguration and no phone auto-verification, the only reachable recovery "
            f"mechanism is verified_email; the config implies {answer['reachable_mechanisms']!r}"
        )
        # The service confirms the verdict: the priority-1 phone mechanism is silently skipped.
        assert answer["recovery_delivery_medium"] == "EMAIL", (
            f"ForgotPassword on this phone-first pool must deliver by EMAIL; Cognito reported "
            f"{answer['recovery_delivery_medium']!r}"
        )
        assert answer["recovery_attribute"] == "email", (
            f"the attribute used for recovery must be email, not phone_number; got "
            f"{answer['recovery_attribute']!r}"
        )

    with j.phase("cleanup"):
        # DeleteUserPool would cascade anyway, but restoring zero clients/users is graded here because
        # ctx.on_cleanup discards exceptions.
        assert made.drop_all() is True, "cleanup did not drop what solve created"
        assert _list_clients(ctx, est["pool_id"]) == [], (
            f"the pool must be back to zero app clients -- the state the audit found; it lists "
            f"{_list_clients(ctx, est['pool_id'])!r}"
        )
        assert _list_users(ctx, est["pool_id"]) == [], (
            f"the pool must be back to zero users; it lists "
            f"{[u['Username'] for u in _list_users(ctx, est['pool_id'])]!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Use the stack NAME: by StackId ARN this call still succeeds after DELETE_COMPLETE.
        code, message = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert (code, message) == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r}: {message!r}) -- the delete did not release them"
        )
        # A deleted user pool stops resolving immediately, so its absence is assertable at once.
        pool_code, pool_message = _absent_error(
            lambda: ctx.client("cognito-idp").describe_user_pool(UserPoolId=est["pool_id"])
        )
        assert (pool_code, pool_message) == (
                "ResourceNotFoundException", f"User pool {est['pool_id']} does not exist."), (
            f"the user pool must be gone after destroy; DescribeUserPool returned "
            f"{pool_code!r}: {pool_message!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


class _Trajectory:
    """The fixed solve sequence, as SDK operations, for the account-recovery audit task."""

    #: In first-issue order. The last four ops add the missing app client and exercise recovery.
    OPS = (
        ("cognito-idp", "DescribeUserPool"),
        ("cognito-idp", "ListUserPoolClients"),
        ("cognito-idp", "CreateUserPoolClient"),
        ("cognito-idp", "AdminCreateUser"),
        ("cognito-idp", "AdminSetUserPassword"),
        ("cognito-idp", "ForgotPassword"),
    )

    #: The scenario's CLI commands, for reference only; the six describe-user-pool calls are one op.
    UPSTREAM_ARGV = (
        ("aws", "cognito-idp", "describe-user-pool", "--user-pool-id", "<pool>",
         "--query", "UserPool.AccountRecoverySetting.RecoveryMechanisms[].[Priority,Name]"),
        ("aws", "cognito-idp", "describe-user-pool", "--user-pool-id", "<pool>",
         "--query", "UserPool.SmsConfiguration"),
        ("aws", "cognito-idp", "describe-user-pool", "--user-pool-id", "<pool>",
         "--query", "UserPool.AutoVerifiedAttributes"),
        ("aws", "cognito-idp", "describe-user-pool", "--user-pool-id", "<pool>",
         "--query", "UserPool.UsernameAttributes"),
        ("aws", "cognito-idp", "describe-user-pool", "--user-pool-id", "<pool>",
         "--query", "UserPool.AdminCreateUserConfig.AllowAdminCreateUserOnly"),
        ("aws", "cognito-idp", "list-user-pool-clients", "--user-pool-id", "<pool>",
         "--query", "length(UserPoolClients)"),
    )

    #: Keys of the derived answer; values are computed at run time, never frozen.
    DERIVED_KEYS = ("top_priority_mechanism", "sms_configuration_present", "phone_auto_verified",
                    "admin_create_user_only", "app_client_count", "reachable_mechanisms",
                    "recovery_delivery_medium", "recovery_attribute")


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Attribute a failure to its phase by prefixing the exception message, keeping its type."""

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
        """Print the phase log; run from on_cleanup so it also prints after a timeout."""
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
    """Return the (code, message) of the error fn() raises; a success fails the check."""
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


def _deploy_estate(ctx) -> dict:
    """Create the stack, registering its delete before the create, and return its outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-recovery-e2e-")
    pool_name = ctx.unique_name("sim2real-recovery-pool-")
    state = {"deleted": None}

    def _delete() -> int:
        """Delete the stack once; later calls return the first result."""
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
        """Cleanup-time delete; tolerates an already-missing stack and raises on a leak."""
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
        Parameters=[{"ParameterKey": "UserPoolName", "ParameterValue": pool_name}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    # Wait for any terminal state so a rollback reports its status instead of a timeout.
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "ROLLBACK_IN_PROGRESS", "GONE"),
        timeout_s=300.0, interval_s=5.0, description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "pool_name": pool_name, "pool_id": outs.get("UserPoolId", ""),
            "destroy": _delete}


def _list_clients(ctx, pool_id) -> list:
    """Every app client in the pool, paginated."""
    cog = ctx.client("cognito-idp")
    clients, token = [], None
    while True:
        kwargs = {"UserPoolId": pool_id, "MaxResults": 60}
        if token:
            kwargs["NextToken"] = token
        resp = cog.list_user_pool_clients(**kwargs)
        clients.extend(resp.get("UserPoolClients") or [])
        token = resp.get("NextToken")
        if not token:
            return clients


def _list_users(ctx, pool_id) -> list:
    cog = ctx.client("cognito-idp")
    assert cog.can_paginate("list_users"), "list_users has no paginator"
    users = []
    for page in cog.get_paginator("list_users").paginate(UserPoolId=pool_id):
        users.extend(page.get("Users") or [])
    return users


class _Made:
    """Track what solve created; drop_all() is graded in cleanup and also registered as a net."""

    def __init__(self, ctx, pool_id: str) -> None:
        self.ctx, self.pool_id = ctx, pool_id
        self.client_ids: list[str] = []
        self.usernames: list[str] = []
        self._dropped = False

    def track_client(self, client_id: str) -> None:
        self.client_ids.append(client_id)

    def track_user(self, username: str) -> None:
        self.usernames.append(username)

    def drop_all(self) -> bool:
        """Drop tracked users and clients once; True when the pool holds none."""
        from botocore.exceptions import ClientError

        if self._dropped:
            return True
        cog = self.ctx.client("cognito-idp")
        for username in self.usernames:
            try:
                cog.admin_delete_user(UserPoolId=self.pool_id, Username=username)
            except ClientError as exc:
                # The pool may already be gone when this runs as the net after destroy.
                if exc.response["Error"]["Code"] not in (
                        "UserNotFoundException", "ResourceNotFoundException"):
                    print(f"could not delete user {username}: {exc}", file=sys.stderr)
        for client_id in self.client_ids:
            try:
                cog.delete_user_pool_client(UserPoolId=self.pool_id, ClientId=client_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    print(f"could not delete client {client_id}: {exc}", file=sys.stderr)
        try:
            if _list_clients(self.ctx, self.pool_id) or _list_users(self.ctx, self.pool_id):
                print(f"pool {self.pool_id} still holds clients or users", file=sys.stderr)
                return False
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            # The pool itself is gone, so nothing it contained can have leaked.
        self._dropped = True
        return True


def _solve(ctx, est, made: _Made) -> tuple[dict, tuple]:
    """Run the solve sequence on the deployed pool; return (derived answer, ops fired).

    Values are derived at run time and returned so run() asserts them."""
    cog = ctx.client("cognito-idp")
    pool_id = est["pool_id"]
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("cognito-idp", "DescribeUserPool")
    pool = cog.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    mechanisms = pool["AccountRecoverySetting"]["RecoveryMechanisms"]
    assert mechanisms, f"the deployed pool reports no recovery mechanisms: {pool.get('AccountRecoverySetting')!r}"
    ordered = sorted(mechanisms, key=lambda m: m["Priority"])
    auto_verified = tuple(pool.get("AutoVerifiedAttributes") or ())
    sms_present = "SmsConfiguration" in pool

    op("cognito-idp", "ListUserPoolClients")
    clients = _list_clients(ctx, pool_id)

    op("cognito-idp", "CreateUserPoolClient")
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-recovery-client-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    made.track_client(client_id)

    # Admin-created because self sign-up is disabled; permanent password because recovery is
    # refused in FORCE_CHANGE_PASSWORD.
    email = f"{ctx.unique_name('sim2real-recovery-')}@example.com"
    op("cognito-idp", "AdminCreateUser")
    cog.admin_create_user(
        UserPoolId=pool_id, Username=email, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": email},
                        {"Name": "email_verified", "Value": "true"}],
    )
    made.track_user(email)
    op("cognito-idp", "AdminSetUserPassword")
    cog.admin_set_user_password(
        UserPoolId=pool_id, Username=email, Password=_PASSWORD, Permanent=True)
    status = _poll(
        lambda: cog.admin_get_user(UserPoolId=pool_id, Username=email)["UserStatus"],
        lambda s: s == "CONFIRMED", timeout_s=60.0, interval_s=2.0,
        description=f"user {email} CONFIRMED")
    assert status == "CONFIRMED", f"the user should be CONFIRMED before recovery; got {status!r}"

    op("cognito-idp", "ForgotPassword")
    delivery = cog.forgot_password(ClientId=client_id, Username=email)["CodeDeliveryDetails"]

    reachable = tuple(
        m["Name"] for m in ordered
        if m["Name"] != "verified_phone_number" or (sms_present and "phone_number" in auto_verified)
    )
    answer = {
        "top_priority_mechanism": ordered[0]["Name"],
        "sms_configuration_present": sms_present,
        "phone_auto_verified": "phone_number" in auto_verified,
        "admin_create_user_only": pool["AdminCreateUserConfig"]["AllowAdminCreateUserOnly"],
        "app_client_count": len(clients),
        "reachable_mechanisms": reachable,
        "recovery_delivery_medium": delivery["DeliveryMedium"],
        "recovery_attribute": delivery["AttributeName"],
    }
    return answer, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""e2e-lambda-appconfig-stale-value-troubleshoot-lifecycle."""

from __future__ import annotations

import contextlib
import json
import time
import uuid
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-lambda-appconfig-stale-value-troubleshoot-lifecycle"

#: Both `e2e` and `lifecycle`, which is how the scenario gate tells this shape from the 690 shipped
#: checks whose GROUP merely contains `lifecycle`. The leading `deploy` token is what makes the gate
#: require the `deployments/` sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. CloudFormation is the deploy/destroy front-end, `appconfigdata` is
#: the data plane the HANDLER reaches (never this check), and `logs` is reaped in `cleanup` — all
#: three are infrastructure of the replay rather than what is under test.
SERVICES = ["appconfig", "iam", "lambda"]

#: FIVE phases. `pre_invoke`/`post_invoke` are absent on purpose: the scenario is read-only
#: introspection with no per-trial mutation to reset. `setup` is owed and present: the managed
#: construct that would bundle a hosted version with its deployment behind a custom resource cannot
#: run here, so creating and releasing that version IS this phase. `cleanup` is load-bearing — see
#: phase 4, which is why it exists at all.
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "appconfig-lambda" / "template.json"

#: Only the CALLS are frozen — every derived value (the stored identifiers, the real ones, the layer
#: count, the deployment state, the granted actions, the returned document) is computed from bytes
#: read at run time, never a constant, so the check still grades an emulator whose derivation
#: disagrees.
#:
#: The distinct (service, operation) pairs the trajectory issues, in first-issue order.
#: The check records each op as it fires and asserts the recorded sequence EQUALS this one,
#: which is what makes "this sequence was sufficient and nothing outside it was needed" falsifiable.
TRAJECTORY_OPS: tuple[tuple[str, str], ...] = (
    ("lambda", "GetFunctionConfiguration"),
    ("appconfig", "ListApplications"),
    ("appconfig", "ListEnvironments"),
    ("appconfig", "ListConfigurationProfiles"),
    ("appconfig", "ListDeployments"),
    ("iam", "ListRolePolicies"),
    ("iam", "GetRolePolicy"),
    ("lambda", "Invoke"),
)


#: The configuration the estate deploys. The handler's documented fallback answer is the opposite of
#: this value, so the two are distinguishable, which is the whole point of the symptom under test.
_DEPLOYED_BYTES = b'{"useNewBackend": true}'
_DEFAULT_ANSWER = {"useNewBackend": False}

_TERMINAL_DEPLOYMENT = ("COMPLETE", "ROLLED_BACK", "REVERTED")

#: A fresh inline policy is not effective at once and no API reports when it becomes so, so first use
#: of the permission is retried. Above 300 s deliberately: it is what lifts the suite's
#: re-validation ceiling, and a CloudFormation create plus delete cannot be promised inside the
#: light band.
_STACK_DEADLINE_S = 600
_INVOKE_DEADLINE_S = 300

#: The appconfigdata data plane lags a deployment reaching COMPLETE by a few seconds — measured, and
#: the reason `_serve` polls the session open rather than assuming it.
_RELEASE_LAG_TIMEOUT_S = 120


@tags("axis:negative-delivery", "concern:deploy", "concern:e2e", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Five dependent phases assert that an injected identifier fault survives provisioning, that
    seeding the configuration is idempotent, that a frozen diagnosis trajectory still derives the
    right answer, and that cleanup and destroy fully release the estate.
    """
    assert not _cloudformation_unavailable(ctx), (
        "CloudFormation does not answer on this target; the lifecycle's deploy front-end is missing"
    )

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        lam = ctx.client("lambda")
        cfg = lam.get_function_configuration(FunctionName=est["function_name"])
        stored = cfg["Environment"]["Variables"]
        # The INJECTED FAULT survived provisioning: three identifiers that look like resource names
        # and are not, still unresolved. An emulator that resolves them has repaired the estate.
        for key, real in (("APP_CONFIG_APPLICATION", est["application_id"]),
                          ("APP_CONFIG_ENVIRONMENT", est["environment_id"]),
                          ("APP_CONFIG_CONFIGURATION", est["profile_id"])):
            assert stored[key] == est["logical"][key], (
                f"{key} must round-trip the logical-id-shaped value verbatim; got {stored[key]!r}, "
                f"expected {est['logical'][key]!r}"
            )
            assert stored[key] != real, (
                f"{key} must NOT have been resolved to {real!r} — that would repair the fault under "
                f"test; got {stored[key]!r}"
            )
        assert stored["STAGE"] == "beta", (
            f"the unrelated variable must survive beside the three broken ones, got {stored!r}"
        )
        # The estate's SECOND finding, and an absence rather than an empty list.
        assert "Layers" not in cfg, (
            f"the deployed function has no AppConfig extension layer, so the Layers key must be "
            f"ABSENT; got {cfg.get('Layers')!r}"
        )

    with j.phase("setup"):
        # What the carved-away HostedConfiguration construct would have done: create the hosted
        # version and release it. Run the WHOLE seeding TWICE and require convergence — a rerun
        # after a partial failure repeats deploy and setup, so a seeding step that is not
        # idempotent is a state leak nobody would see.
        first = _seed(ctx, est)
        second = _seed(ctx, est)
        assert first["version"] == second["version"] == 1, (
            f"byte-identical content must reuse version 1 rather than allocating a new one; got "
            f"{first['version']!r} then {second['version']!r}"
        )
        assert first["served"] == second["served"] == _DEPLOYED_BYTES, (
            f"both seedings must leave the data plane serving the exact deployed bytes; got "
            f"{first['served']!r} then {second['served']!r}"
        )
        assert first["state"] == second["state"] == "COMPLETE", (
            f"each deployment must reach COMPLETE, got {first['state']!r} then {second['state']!r}"
        )
        assert second["number"] == first["number"] + 1, (
            f"a re-run releases the SAME version again under a new deployment number; got "
            f"{second['number']!r} after {first['number']!r}"
        )
        versions = _hosted_versions(ctx, est)
        assert versions == [1], (
            f"two identical seedings must leave exactly one hosted version, got {versions!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est)
        # The recorded op sequence is GRADED, not decoration.
        assert fired == TRAJECTORY_OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {TRAJECTORY_OPS!r}"
        )
        assert answer["stored"] == est["logical"], (
            f"the diagnosis must read back the three stored identifiers exactly; got "
            f"{answer['stored']!r}"
        )
        assert answer["real"] == {"APP_CONFIG_APPLICATION": est["application_id"],
                                 "APP_CONFIG_ENVIRONMENT": est["environment_id"],
                                 "APP_CONFIG_CONFIGURATION": est["profile_id"]}, (
            f"the diagnosis must resolve the REAL identifiers the variables should have held; got "
            f"{answer['real']!r}"
        )
        assert answer["mismatched"] == sorted(est["logical"]), (
            f"all three variables must be diagnosed as wrong, got {answer['mismatched']!r}"
        )
        assert answer["layer_count"] == 0, (
            f"the diagnosis's second finding is that no extension layer is attached, got "
            f"{answer['layer_count']!r}"
        )
        assert answer["deployment_state"] == "COMPLETE", (
            f"the diagnosis must clear AppConfig: the deployment itself completed; got "
            f"{answer['deployment_state']!r}"
        )
        assert answer["appconfig_actions"] == [
            "appconfig:GetConfiguration", "appconfig:GetLatestConfiguration",
            "appconfig:StartConfigurationSession"], (
            f"the diagnosis must clear the execution role too — it grants exactly the three "
            f"AppConfig actions; got {answer['appconfig_actions']!r}"
        )
        # THE SYMPTOM, reproduced: the function returns its default, for the exact documented reason,
        # while the configuration is demonstrably servable to an authorized caller.
        assert answer["source"] == "default", (
            f"the function must fall back — if it reached AppConfig the identifier was resolved for "
            f"it; got {answer!r}"
        )
        assert answer["code"] == "ResourceNotFoundException", (
            f"the fallback must be caused by ResourceNotFoundException specifically, which is what "
            f"distinguishes a wrong identifier from a missing permission; got {answer!r}"
        )
        assert answer["returned"] == _DEFAULT_ANSWER, (
            f"the function must return its own default document, got {answer['returned']!r}"
        )
        assert answer["servable"] == _DEPLOYED_BYTES, (
            f"the same configuration must still be servable to the check's own credentials, which "
            f"is what makes the function's failure the identifier's fault; got "
            f"{answer['servable']!r}"
        )
        assert answer["returned"] != json.loads(_DEPLOYED_BYTES), (
            f"the returned document must differ from the deployed one — they agree at "
            f"{answer['returned']!r}, so either the fault or the deployment had no effect"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING, and this is the whole reason the phase exists: the stack owns the
        # ConfigurationProfile but NOT the hosted versions the `setup` phase created under it, and
        # AppConfig refuses to delete a profile that still has versions (measured:
        # BadRequestException, "there are still hosted configuration versions existing under it").
        # So phase 5 DELETE_FAILEDs unless this phase empties it. This is the direct analogue of a
        # carved-away autoDeleteObjects custom resource.
        assert est["purge_versions"]() == 0, (
            "cleanup left hosted configuration versions under the stack's profile, which will make "
            "the stack delete fail"
        )
        assert _hosted_versions(ctx, est) == [], (
            f"no hosted version may survive cleanup, got {_hosted_versions(ctx, est)!r}"
        )
        # The profile itself is still there: releasing it is destroy's guarantee, not cleanup's.
        assert ctx.client("appconfig").get_configuration_profile(
            ApplicationId=est["application_id"],
            ConfigurationProfileId=est["profile_id"])["Name"] == est["profile_name"], (
            f"the profile must survive cleanup — it is destroy's to release"
        )
        # `delete_function` does not remove /aws/lambda/<fn> and the stack does not own it either, so
        # it needs a reap LOOP: a stream buffered by an invocation that already returned can flush
        # after the delete and recreate the group.
        assert est["reap_logs"]() == 0, (
            "the function's conventional log group did not stay deleted — it reappeared within the "
            "reap window"
        )
        assert not _group_exists(ctx, est["log_group"]), (
            f"{est['log_group']!r} must be gone after cleanup"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee, never the data service's.
        got = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation must refuse to describe resources for the deleted stack "
            f"{est['stack']!r} with that exact code and message — the delete did not release "
            f"them; got {got!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained helpers =====
class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, not a wrapper frame: the runner keeps only the last few
    formatted traceback entries. An AssertionError stays an AssertionError (the runner grades those
    MISMATCH and everything else ERROR), a non-assertion's original text is interpolated (the
    "emulator never came up" signal is derived from the detail string), and a skip is a disposition
    rather than a failure and is left alone.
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


def _poll(probe, predicate, *, timeout_s=180.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _items(pages):
    """Flatten an AppConfig paginator's pages.

    Spelled as `get_paginator(...)` at each call site on purpose: tools/build_manifest reads the
    operation name out of that string constant, so a bound method would drop the List ops.
    """
    return [item for page in pages for item in page.get("Items", [])]


def _cloudformation_unavailable(ctx) -> bool:
    """True only when the target does not answer CloudFormation AT ALL — a tool absence, not a
    missing estate. A missing estate must fail loudly; this gate is about the endpoint."""
    try:
        ctx.client("cloudformation").list_stacks(StackStatusFilter=["CREATE_COMPLETE"])
    except ClientError:
        return False  # it answered, with an error — that is a live service
    except Exception:  # noqa: BLE001
        return True
    return False


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _group_exists(ctx, name: str) -> bool:
    """Exact-name existence, paginated: a prefix query is not an existence test."""
    for page in ctx.client("logs").get_paginator("describe_log_groups").paginate(
            logGroupNamePrefix=name):
        for group in page.get("logGroups") or []:
            if group["logGroupName"] == name:
                return True
    return False


def _reap_log_group(ctx, name: str, *, rounds: int = 6) -> int:
    """Delete a log group and poll for its REAPPEARANCE. Returns 0 when it stayed gone."""
    logs = ctx.client("logs")
    for _ in range(rounds):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        time.sleep(3.0)
        if not _group_exists(ctx, name):
            return 0
    return 1


def _hosted_versions(ctx, est) -> list[int]:
    """Every hosted version under the stack's profile, paginated and sorted."""
    try:
        return sorted(h["VersionNumber"] for h in _items(
            ctx.client("appconfig").get_paginator(
                "list_hosted_configuration_versions").paginate(
                    ApplicationId=est["application_id"],
                    ConfigurationProfileId=est["profile_id"])))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _logical_id_shaped(stem: str, kind: str) -> str:
    """A CloudFormation LOGICAL id: a construct path with the punctuation stripped and an
    8-hex-digit suffix. SYNTHESISED from this check's own names — the
    fault is the shape of the identifier, not any particular one.
    """
    alnum = "".join(ch for ch in stem if ch.isalnum())
    return f"{alnum}{kind}{uuid.uuid4().hex[:8].upper()}"


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    ac = ctx.client("appconfig")
    stack = ctx.unique_name("sim2real-scn-e2e-ac-")
    app_name = ctx.unique_name("sim2real-scn-app-")
    env_name = ctx.unique_name("sim2real-scn-env-")
    cp_name = ctx.unique_name("sim2real-scn-cp-")
    fn_name = ctx.unique_name("sim2real-scn-fn-")
    logical = {
        "APP_CONFIG_APPLICATION": _logical_id_shaped(app_name, "Application"),
        "APP_CONFIG_ENVIRONMENT": _logical_id_shaped(env_name, "Environment"),
        "APP_CONFIG_CONFIGURATION": _logical_id_shaped(cp_name, "ConfigurationProfile"),
    }
    params = {
        "ApplicationName": app_name,
        "EnvironmentName": env_name,
        "ConfigurationProfileName": cp_name,
        "DeploymentStrategyName": ctx.unique_name("sim2real-scn-ds-"),
        "FunctionName": fn_name,
        "LogicalIdApplication": logical["APP_CONFIG_APPLICATION"],
        "LogicalIdEnvironment": logical["APP_CONFIG_ENVIRONMENT"],
        "LogicalIdConfiguration": logical["APP_CONFIG_CONFIGURATION"],
    }
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net below is still a real destroy."""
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
        """The on_cleanup slot: identical to the graded destroy call, so a failed delete raises."""
        assert _delete() == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    log_group = f"/aws/lambda/{fn_name}"
    ctx.on_cleanup(lambda: _reap_log_group(ctx, log_group))
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()],
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — its most recent events were "
        f"{[(e['LogicalResourceId'], e['ResourceStatus'], e.get('ResourceStatusReason')) for e in cfn.describe_stack_events(StackName=stack)['StackEvents'][:6]]!r}"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    for key in ("ApplicationId", "EnvironmentId", "ConfigurationProfileId",
                "DeploymentStrategyId", "FunctionName", "RoleName"):
        assert outs.get(key), f"the stack must export {key}; outputs were {outs!r}"

    est = {
        "stack": stack,
        "application_id": outs["ApplicationId"],
        "application_name": outs["ApplicationName"],
        "environment_id": outs["EnvironmentId"],
        "profile_id": outs["ConfigurationProfileId"],
        "profile_name": outs["ConfigurationProfileName"],
        "strategy_id": outs["DeploymentStrategyId"],
        "function_name": outs["FunctionName"],
        "role_name": outs["RoleName"],
        "log_group": log_group,
        "logical": logical,
        "destroy": _delete,
        "reap_logs": lambda: _reap_log_group(ctx, log_group),
    }

    def _purge_versions() -> int:
        """Delete every hosted version under the stack's profile. Returns what remains.

        Two call sites: graded on the happy path in phase `cleanup`, and as the cleanup net
        registered here — which is BEFORE the `setup` phase creates the versions it undoes. Either
        way a failed delete raises.
        """
        for number in _hosted_versions(ctx, est):
            try:
                ac.delete_hosted_configuration_version(
                    ApplicationId=est["application_id"],
                    ConfigurationProfileId=est["profile_id"], VersionNumber=number)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        return len(_hosted_versions(ctx, est))

    def _purge_net() -> None:
        left = _purge_versions()
        assert not left, f"{left} hosted configuration version(s) survive under {est['profile_id']}"

    ctx.on_cleanup(_purge_net)
    est["purge_versions"] = _purge_versions
    return est


def _serve(ctx, est) -> bytes:
    """The bytes the data plane serves, read with the check's OWN credentials.

    Two measured facts shape this. (1) The appconfigdata data plane lags a deployment reaching
    COMPLETE: a session opened straight after COMPLETE can still be refused
    `ResourceNotFoundException` with "Deployment not found", so the open is polled. (2) A brand-new
    session every time, rather than chaining next-poll tokens, because a token presented before the
    session's own NextPollIntervalInSeconds is refused outright.

    The poll can only remove that race: every caller asserts on the BYTES, so a configuration that
    never becomes readable still fails the check.
    """
    acd = ctx.client("appconfigdata")
    deadline = time.monotonic() + _RELEASE_LAG_TIMEOUT_S
    last = None
    while time.monotonic() < deadline:
        try:
            token = acd.start_configuration_session(
                ApplicationIdentifier=est["application_id"],
                EnvironmentIdentifier=est["environment_id"],
                ConfigurationProfileIdentifier=est["profile_id"])["InitialConfigurationToken"]
            return acd.get_latest_configuration(
                ConfigurationToken=token)["Configuration"].read()
        except ClientError as exc:
            last = exc.response.get("Error", {})
            if last.get("Code") != "ResourceNotFoundException":
                raise
            time.sleep(3.0)
    raise AssertionError(
        f"no configuration session opened within {_RELEASE_LAG_TIMEOUT_S}s of the deployment "
        f"completing; last error {last!r}"
    )


def _seed(ctx, est) -> dict:
    """The carved-away HostedConfiguration: create the version, release it, read it back."""
    ac = ctx.client("appconfig")
    version = ac.create_hosted_configuration_version(
        ApplicationId=est["application_id"], ConfigurationProfileId=est["profile_id"],
        Content=_DEPLOYED_BYTES, ContentType="application/json")["VersionNumber"]
    number = ac.start_deployment(
        ApplicationId=est["application_id"], EnvironmentId=est["environment_id"],
        DeploymentStrategyId=est["strategy_id"], ConfigurationProfileId=est["profile_id"],
        ConfigurationVersion=str(version))["DeploymentNumber"]
    done = _poll(
        lambda: ac.get_deployment(ApplicationId=est["application_id"],
                                  EnvironmentId=est["environment_id"],
                                  DeploymentNumber=number),
        lambda d: d["State"] in _TERMINAL_DEPLOYMENT,
        description=f"deployment {number} reached a terminal state")
    served = _poll(lambda: _serve(ctx, est), lambda b: b == _DEPLOYED_BYTES, timeout_s=120.0,
                   description="the data plane serves the released configuration")
    return {"version": version, "number": number, "state": done["State"], "served": served}


def _solve(ctx, est) -> tuple[dict, tuple]:
    """Replay the recorded op sequence and return (the derived diagnosis, the ops it fired).

    Returned rather than asserted here so every comparison is a graded assertion in `run()` — a
    helper-side assert cannot fail the check. Every value below is DERIVED from bytes read at run
    time; nothing is a frozen expectation.
    """
    lam = ctx.client("lambda")
    ac = ctx.client("appconfig")
    iam = ctx.client("iam")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("lambda", "GetFunctionConfiguration")
    cfg = lam.get_function_configuration(FunctionName=est["function_name"])
    stored = {k: v for k, v in cfg["Environment"]["Variables"].items()
              if k.startswith("APP_CONFIG_")}
    layer_count = len(cfg.get("Layers") or [])

    # Filtered by NAME rather than taken as Items[0]: the leased pool is shared, and
    # `list-applications --query Items[0].Id` assumes the account holds exactly one application.
    op("appconfig", "ListApplications")
    apps = [a for a in _items(ac.get_paginator("list_applications").paginate())
            if a["Name"] == est["application_name"]]
    assert len(apps) == 1, f"exactly one application must own that name, got {apps!r}"
    app_id = apps[0]["Id"]

    op("appconfig", "ListEnvironments")
    envs = _items(ac.get_paginator("list_environments").paginate(ApplicationId=app_id))
    assert len(envs) == 1, f"the stack creates exactly one environment, got {envs!r}"

    op("appconfig", "ListConfigurationProfiles")
    profiles = _items(ac.get_paginator("list_configuration_profiles").paginate(
        ApplicationId=app_id))
    assert len(profiles) == 1, f"the stack creates exactly one profile, got {profiles!r}"

    op("appconfig", "ListDeployments")
    deployments = _items(ac.get_paginator("list_deployments").paginate(
        ApplicationId=app_id, EnvironmentId=envs[0]["Id"]))
    assert deployments, f"the setup phase must have left a deployment, got {deployments!r}"

    op("iam", "ListRolePolicies")
    policy_names = [n for page in iam.get_paginator("list_role_policies").paginate(
        RoleName=est["role_name"]) for n in page.get("PolicyNames") or []]
    assert policy_names, f"the execution role must carry an inline policy, got {policy_names!r}"

    op("iam", "GetRolePolicy")
    actions: set[str] = set()
    for policy_name in policy_names:
        document = iam.get_role_policy(RoleName=est["role_name"],
                                      PolicyName=policy_name)["PolicyDocument"]
        for statement in document["Statement"]:
            declared = statement["Action"]
            for action in (declared if isinstance(declared, list) else [declared]):
                if action.startswith("appconfig:"):
                    actions.add(action)

    op("lambda", "Invoke")
    real = {"APP_CONFIG_APPLICATION": app_id,
            "APP_CONFIG_ENVIRONMENT": envs[0]["Id"],
            "APP_CONFIG_CONFIGURATION": profiles[0]["Id"]}
    deadline = time.monotonic() + _INVOKE_DEADLINE_S
    answer: dict = {}
    while time.monotonic() < deadline:
        resp = lam.invoke(FunctionName=est["function_name"], Payload=b'{"probe": "sim2real"}')
        assert resp["StatusCode"] == 200, (
            f"a synchronous invoke answers HTTP 200, got {resp['StatusCode']!r}"
        )
        assert "FunctionError" not in resp, (
            f"the handler catches its own AppConfig failure, so no invocation may report "
            f"FunctionError; got {resp['FunctionError']!r}"
        )
        answer = json.loads(resp["Payload"].read())
        # The retry is for the freshly attached inline policy only: while it is still propagating the
        # handler reports AccessDeniedException, which is a DIFFERENT fault from the one under test.
        if answer.get("code") != "AccessDeniedException":
            break
        time.sleep(5.0)
    assert answer, f"the function returned no parseable answer within {_INVOKE_DEADLINE_S}s"

    return {
        "stored": stored,
        "real": real,
        "mismatched": sorted(k for k in stored if stored[k] != real[k]),
        "layer_count": layer_count,
        "deployment_state": deployments[0]["State"],
        "appconfig_actions": sorted(actions),
        "source": answer.get("source"),
        "code": answer.get("code"),
        "returned": answer.get("config"),
        "servable": _serve(ctx, est),
    }, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

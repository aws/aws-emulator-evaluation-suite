"""e2e-osdocstat-document-request-status-logs-lifecycle."""

from __future__ import annotations

import contextlib
import json
import time
import urllib.error
import urllib.request
from pathlib import Path

from behavioral_harness import tags
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

CHECK = "e2e-osdocstat-document-request-status-logs-lifecycle"

#: Both `e2e` and `lifecycle` (the check lint's marker for this shape); the leading `deploy` token makes
#: the check lint require the deployments/ sibling this check applies.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. cloudformation is the replay's deploy/destroy front-end.
SERVICES = ["logs", "opensearch"]

#: FIVE phases. `setup` seeds a document and makes the GET the question is about. There is no
#: `pre_invoke` or `post_invoke`: the task is read-only, with nothing to prepare or restore.
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "osdocstat-domain" / "template.json"

#: Declared deadlines (seconds). Over 300, so the suite's per-check ceiling lifts to 1800 s; the
#: measured replay needs ~16 min of domain creation and several of domain deletion.
_DEPLOY_DEADLINE_S = 2400
_DESTROY_DEADLINE_S = 2400
_DATA_PLANE_DEADLINE_S = 300
_DELIVERY_DEADLINE_S = 900

_LABELS = {
    "AUDIT_LOGS": "audit",
    "ES_APPLICATION_LOGS": "application (error)",
    "SEARCH_SLOW_LOGS": "slow-search",
    "INDEX_SLOW_LOGS": "slow-index",
}
_GROUP_OUTPUT = {
    "AUDIT_LOGS": "AuditLogGroupName",
    "ES_APPLICATION_LOGS": "AppLogGroupName",
    "SEARCH_SLOW_LOGS": "SlowSearchLogGroupName",
    "INDEX_SLOW_LOGS": "SlowIndexLogGroupName",
}


@tags("axis:happy-path", "concern:deploy", "concern:e2e", "concern:eventing", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """An FGAC OpenSearch domain's live DescribeDomain derives which log types are enabled and
    their groups; the audit log's own records confirm two document GETs (one found, one not) are
    authenticated, authorised and indistinguishable by outcome, with no other group mentioning either."""
    trajectory = _Trajectory
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> the trace survives a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        outs = est["outputs"]
        assert outs.get("OpenSearchDomainName") == est["domain"], (
            f"expected the stack to name the domain {est['domain']!r}, got {outs!r}"
        )
        assert outs.get("OpenSearchDomainEndpoint"), f"the stack produced no endpoint output: {outs!r}"
        groups = {lt: outs.get(key) for lt, key in _GROUP_OUTPUT.items()}
        assert all(groups.values()) and len(set(groups.values())) == 4, (
            f"expected four distinct log group outputs, got {groups!r}"
        )
        base = f"{ctx.endpoint_url(outs['OpenSearchDomainEndpoint'])}"

    with j.phase("setup"):
        _poll_until(lambda: _signed(ctx, "GET", f"{base}/")[0], lambda s: s == 200,
                    timeout_s=_DATA_PLANE_DEADLINE_S, interval_s=10.0,
                    description=f"the data plane at {base} answers GET / with 200")
        # The audit-config step, run twice: the second run must find it already
        # enabled and change nothing (setup can rerun after a partial failure).
        first = _ensure_audit_logging(ctx, base)
        second = _ensure_audit_logging(ctx, base)
        assert first == "patched" and second == "already-enabled", (
            f"expected the audit-config step to patch once and then find it enabled, got "
            f"{first!r} then {second!r}"
        )
        index = "changesets"
        status, body = _signed(ctx, "PUT", f"{base}/{index}",
                               {"settings": {"number_of_shards": 1, "number_of_replicas": 0}})
        assert status == 200, f"expected PUT /{index} to create the index, got {status}: {body!r}"
        status, body = _signed(ctx, "PUT", f"{base}/{index}",
                               {"settings": {"number_of_shards": 1, "number_of_replicas": 0}})
        err_type = (body.get("error") or {}).get("type") if isinstance(body, dict) else None
        assert (status, err_type) == (400, "resource_already_exists_exception"), (
            f"expected a second PUT /{index} to be refused 400 resource_already_exists_exception "
            f"(setup tolerates exactly that), got {status}: {body!r}"
        )
        present = ctx.unique_name("changeset-")
        missing = ctx.unique_name("changeset-")
        status, body = _signed(ctx, "PUT", f"{base}/{index}/_doc/{present}?refresh=true",
                               {"id": present, "status": "indexed"})
        assert status == 201, f"expected the seed document to be created, got {status}: {body!r}"
        got_present = _signed(ctx, "GET", f"{base}/{index}/_doc/{present}")
        assert got_present[0] == 200 and got_present[1].get("found") is True, (
            f"expected the GET the user asks about to return 200 found=true, got {got_present!r}"
        )
        got_missing = _signed(ctx, "GET", f"{base}/{index}/_doc/{missing}")
        assert got_missing[0] == 404, (
            f"expected the twin GET of an unseeded id to return 404, got {got_missing!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est["domain"])
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert answer["enabled"] == ["application (error)", "audit", "slow-index", "slow-search"], (
            f"expected the derivation to find all four log types enabled, got {answer['enabled']!r}"
        )
        for lt, group in groups.items():
            assert answer["groups"].get(lt) == group, (
                f"expected {lt} to publish to the stack's own group {group!r}, the domain says "
                f"{answer['groups'].get(lt)!r}"
            )
        # The answer's claim, checked against the delivered logs: both GETs are in the audit log,
        # as records that do not differ by outcome.
        records = _poll_until(
            lambda: _doc_records(ctx, groups["AUDIT_LOGS"], present, missing),
            lambda rs: {(w, k) for w, k, _ in rs} >= {("present", "REST"), ("missing", "REST"),
                                                    ("present", "GetRequest"),
                                                    ("missing", "GetRequest")},
            timeout_s=_DELIVERY_DEADLINE_S, interval_s=15.0,
            description=f"audit records for both GETs reach {groups['AUDIT_LOGS']}",
        )
        by = {}
        for which, kind, rec in records:
            by.setdefault((which, kind), []).append(rec)
        for key in (("present", "REST"), ("missing", "REST"), ("present", "GetRequest"),
                    ("missing", "GetRequest")):
            assert len(by[key]) == 1, f"expected exactly one {key} audit record, got {by[key]!r}"
        for kind in ("REST", "GetRequest"):
            a = {k: v for k, v in by[("present", kind)][0].items() if k not in trajectory.VOLATILE}
            b = {k: v for k, v in by[("missing", kind)][0].items() if k not in trajectory.VOLATILE}
            assert a == b, (
                f"expected the {kind} audit record of the 200 GET and the 404 GET to be "
                f"indistinguishable; 200 -> {a!r}, 404 -> {b!r}"
            )
            leaky = [k for k in a if any(w in k.lower() for w in ("status", "response", "code"))]
            assert leaky == [], f"expected no status-bearing field in the {kind} record, got {leaky!r}"
        assert by[("present", "REST")][0].get("audit_category") == "AUTHENTICATED", (
            f"expected the REST record to be AUTHENTICATED, got {by[('present', 'REST')][0]!r}"
        )
        assert by[("present", "GetRequest")][0].get("audit_category") == "GRANTED_PRIVILEGES", (
            f"expected the transport record to be GRANTED_PRIVILEGES, got "
            f"{by[('present', 'GetRequest')][0]!r}"
        )
        # The other three groups: none of them records either request.
        for lt in ("ES_APPLICATION_LOGS", "SEARCH_SLOW_LOGS", "INDEX_SLOW_LOGS"):
            mentions = [m for m in _messages(ctx, groups[lt]) if present in m or missing in m]
            assert mentions == [], (
                f"expected the {lt} group never to record a document GET, got {mentions[:3]!r}"
            )

    with j.phase("cleanup"):
        # COSMETIC: the stack's delete removes the domain regardless. What this phase asserts is
        # that the seeded state the setup created is removable and the removal is observable.
        status, body = _signed(ctx, "DELETE", f"{base}/{index}")
        assert status == 200 and body.get("acknowledged") is True, (
            f"expected DELETE /{index} to be acknowledged, got {status}: {body!r}"
        )
        status, body = _signed(ctx, "GET", f"{base}/{index}/_doc/{present}")
        err_type = (body.get("error") or {}).get("type") if isinstance(body, dict) else None
        assert (status, err_type) == (404, "index_not_found_exception"), (
            f"expected the seeded document's index to be gone, got {status}: {body!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        code, message = _absent(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        expected_message = f"Stack with id {est['stack']} does not exist"
        assert (code, message) == ("ValidationError", expected_message), (
            f"expected the deleted stack's refusal to be ('ValidationError', {expected_message!r}), "
            f"got {(code, message)!r}"
        )
        # A real second DeleteStack on the already-gone stack, not the cached result: CloudFormation
        # documents DeleteStack as idempotent, so this must reach the API and stay a no-op.
        est["redelete"]()
        status = _stack_status(ctx, est["stack"])
        assert status == "GONE", (
            f"expected a second real DeleteStack on the already-deleted stack {est['stack']} to "
            f"leave it GONE, got {status!r}"
        )


# ===== helpers (self-contained) =====
class _Trajectory:
    """The expected solve-phase operation sequence, as SDK operations. The derivation (which
    types are enabled) is computed in _solve from the bytes read at run time."""

    OPS: tuple[tuple[str, str], ...] = (("opensearch", "DescribeDomain"),)

    #: Audit fields that differ between ANY two records (time, routing, the request's own id).
    VOLATILE = frozenset({
        "@timestamp", "audit_trace_task_id", "audit_request_remote_address", "audit_node_id",
        "audit_node_name", "audit_rest_request_headers", "audit_rest_request_params",
        "audit_rest_request_path", "audit_trace_doc_id", "audit_transport_headers",
    })


def _solve(ctx, domain_name: str) -> tuple[dict, tuple]:
    fired: list[tuple[str, str]] = []
    fired.append(("opensearch", "DescribeDomain"))
    lpo = ctx.client("opensearch").describe_domain(DomainName=domain_name)["DomainStatus"].get(
        "LogPublishingOptions") or {}
    enabled = sorted(_LABELS.get(k, k) for k, v in lpo.items() if v.get("Enabled"))
    groups = {k: v.get("CloudWatchLogsLogGroupArn", "").split(":log-group:", 1)[-1]
              for k, v in lpo.items()}
    return {"enabled": enabled, "groups": groups}, tuple(fired)


def _ensure_audit_logging(ctx, base: str) -> str:
    """The setup audit step: enable REST + transport auditing with no disabled
    categories, unless already so. Returns which branch ran."""
    status, cur = _signed(ctx, "GET", f"{base}/_opendistro/_security/api/audit")
    assert status == 200, f"expected the audit config to be readable, got {status}: {cur!r}"
    cfg = cur.get("config", {})
    audit = cfg.get("audit", {})
    if (cfg.get("enabled") is True and audit.get("enable_rest") is True
            and audit.get("enable_transport") is True
            and audit.get("disabled_rest_categories") == []
            and audit.get("disabled_transport_categories") == []):
        return "already-enabled"
    patch = [
        {"op": "replace", "path": "/config/enabled", "value": True},
        {"op": "replace", "path": "/config/audit/enable_rest", "value": True},
        {"op": "replace", "path": "/config/audit/enable_transport", "value": True},
        {"op": "replace", "path": "/config/audit/disabled_rest_categories", "value": []},
        {"op": "replace", "path": "/config/audit/disabled_transport_categories", "value": []},
    ]
    status, body = _signed(ctx, "PATCH", f"{base}/_opendistro/_security/api/audit", patch)
    assert status == 200, f"expected the audit config PATCH to succeed, got {status}: {body!r}"
    return "patched"


def _doc_records(ctx, group: str, present: str, missing: str) -> list[tuple[str, str, dict]]:
    """(which doc, record kind, record) for every audit record of a GET of either document."""
    out = []
    for message in _messages(ctx, group):
        try:
            rec = json.loads(message)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        which = "present" if present in message else "missing" if missing in message else None
        if which is None:
            continue
        if rec.get("audit_request_layer") == "REST" and rec.get("audit_rest_request_method") == "GET":
            out.append((which, "REST", rec))
        elif rec.get("audit_transport_request_type") == "GetRequest":
            out.append((which, "GetRequest", rec))
    return out


def _messages(ctx, group: str) -> list[str]:
    """Fully paginated: a FilterLogEvents page can be empty while a nextToken is present."""
    logs = ctx.client("logs")
    out: list[str] = []
    token = None
    while True:
        kwargs = {"logGroupName": group, "limit": 1000}
        if token:
            kwargs["nextToken"] = token
        resp = logs.filter_log_events(**kwargs)
        out.extend(e["message"] for e in resp["events"])
        token = resp.get("nextToken")
        if not token:
            return out


def _signed(ctx, method: str, url: str, body=None):
    """SigV4 ('es') request to the domain's own endpoint -> (status, parsed body)."""
    creds = ctx.client("opensearch")._request_signer._credentials
    assert creds is not None, "expected ctx to wire credentials for signing data-plane requests"
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    aws_req = AWSRequest(method=method, url=url, data=data, headers=headers)
    SigV4Auth(creds.get_frozen_credentials(), "es", ctx.region).add_auth(aws_req)
    req = urllib.request.Request(url, data=data, method=method, headers=dict(aws_req.headers))
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            text = resp.read().decode()
            return resp.status, (json.loads(text) if text else {})
    except urllib.error.HTTPError as exc:
        text = exc.read().decode(errors="replace")
        try:
            return exc.code, json.loads(text)
        except ValueError:
            return exc.code, {"raw": text}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise AssertionError(f"signed {method} {url} did not complete: {type(exc).__name__}: {exc}")


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check. The name rides in the
    exception MESSAGE; an AssertionError stays an AssertionError."""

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


def _poll_until(probe, predicate, *, timeout_s, interval_s, description):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent(fn) -> tuple[str, str]:
    """The error (code, message) fn() raises; a SUCCESS fails the check -- for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _identity(ctx) -> str:
    ident = ctx.client("sts").get_caller_identity()
    arn = ident["Arn"]
    if ":assumed-role/" in arn:
        role = arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
        arn = f"arn:aws:iam::{ident['Account']}:role/{role}"
    return arn


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6); return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-osds-e2e-")
    domain = ctx.unique_name("sim2real-osds-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net below stays a real destroy for S6."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll_until(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                        timeout_s=_DESTROY_DEADLINE_S, interval_s=15.0,
                        description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    def _redelete() -> None:
        """A real, uncached DeleteStack call, for proving the operation's own idempotency."""
        cfn.delete_stack(StackName=stack)

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[
            {"ParameterKey": "DomainName", "ParameterValue": domain},
            {"ParameterKey": "GroupPrefix", "ParameterValue": stack},
            {"ParameterKey": "PolicyName", "ParameterValue": stack},
            {"ParameterKey": "MasterUserArn", "ParameterValue": _identity(ctx)},
        ],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    status = _poll_until(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_DEPLOY_DEADLINE_S, interval_s=20.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "domain": domain, "outputs": outs, "destroy": _delete,
            "redelete": _redelete}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

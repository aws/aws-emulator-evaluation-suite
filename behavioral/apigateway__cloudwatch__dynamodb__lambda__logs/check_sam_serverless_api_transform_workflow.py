"""sam-serverless-api-transform-workflow."""

from __future__ import annotations

import datetime
import json
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sam-serverless-api-transform-workflow"

GROUP = "deployment-order"

SERVICES = ["apigateway", "cloudwatch", "dynamodb", "lambda", "logs"]

DEPLOYMENTS = Path(__file__).parent / "deployments"

_SAM_TEMPLATE = "sam-serverless-api-workflow.yaml"
_BROKEN_TEMPLATE = "sam-serverless-api-workflow-no-write-policy.yaml"

#: The concrete types AWS::Serverless-2016-10-31 has to synthesize from this template. Nothing in the
#: file declares any of them, so their presence in the DEPLOYED stack is the transform's output.
_EXPANDED_TYPES = (
    "AWS::ApiGateway::RestApi",
    "AWS::ApiGateway::Deployment",
    "AWS::ApiGateway::Stage",
    "AWS::Lambda::Function",
    "AWS::Lambda::Permission",
    "AWS::IAM::Role",
    "AWS::DynamoDB::Table",
)


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/AlarmThatSendsEmail.html
@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "concern:deploy",
    "concern:e2e",
    "concern:metrics",
    "concern:negative-classes",
    "concern:representation",
    "dp:api",
    "dp:endpoint",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """A SAM template expands into a stage on a real deployment, a scoped Lambda permission and concrete
    DynamoDB grants, serves a request that writes a row, and drives its alarm, drift and update in place;
    a variant without one DynamoDB action answers a server error and delete_stack removes every resource it made."""
    legs = _Legs(ctx, total=10)

    table_name = _xname(ctx, "samitems")
    fn_name = _xname(ctx, "samwriter")
    api_name = _xname(ctx, "samapi")
    log_group = f"/aws/lambda/{fn_name}"
    namespace = "SimParity/SamApi"
    metric_name = "OrdersWritten" + ctx.unique_name("")[:10]
    marker_v1 = "marker-a"

    # Registered BEFORE the deploy so LIFO runs them AFTER the stack delete.
    ctx.on_cleanup(lambda: _swallow(lambda: ctx.client("dynamodb").delete_table(TableName=table_name)))
    ctx.on_cleanup(
        lambda: _swallow(lambda: ctx.client("logs").delete_log_group(logGroupName=log_group))
    )

    params = {
        "TableName": table_name,
        "FunctionName": fn_name,
        "ApiName": api_name,
        "StageName": "live",
        "MetricNamespace": namespace,
        "MetricName": metric_name,
        "EnvMarker": marker_v1,
    }

    stack = legs.hard(
        "deploy",
        lambda: _deploy_cfn(
            ctx,
            (DEPLOYMENTS / _SAM_TEMPLATE).read_text(),
            parameters=params,
            capabilities=["CAPABILITY_AUTO_EXPAND", "CAPABILITY_IAM", "CAPABILITY_NAMED_IAM"],
            timeout_s=900.0,
        ),
    )
    stack_name = stack["stack_name"]
    outputs = stack["outputs"]
    ctx.on_cleanup(lambda: _delete_stack_deadline(ctx, stack_name, timeout_s=900.0))

    state: dict[str, Any] = {}

    legs.step("expand", lambda: _assert_transform_expanded(ctx, stack_name, outputs, table_name, fn_name))
    legs.step(
        "wiring",
        lambda: _assert_api_writes_and_reads(ctx, outputs, table_name, marker_v1, state),
        requires=("expand",),
    )
    legs.step("logs", lambda: _assert_structured_line(ctx, log_group, state), requires=("wiring",))
    legs.step(
        "metrics",
        lambda: _assert_metric_filter_datapoint(ctx, namespace, metric_name, legs),
        requires=("logs",),
    )
    legs.step(
        "alarm",
        lambda: _assert_alarm_leaves_insufficient_data(ctx, outputs["AlarmName"], legs),
        requires=("metrics",),
    )
    legs.step(
        "update",
        lambda: _assert_update_modifies_not_replaces(ctx, stack_name, params, outputs, table_name, fn_name, state),
        requires=("wiring",),
    )
    legs.step("drift", lambda: _assert_drift_reports_retention_write(ctx, stack_name, log_group), requires=("update",))
    legs.step("denial", lambda: _assert_missing_write_policy_denies(ctx))
    legs.step(
        "teardown",
        lambda: _assert_teardown_stops_serving(ctx, stack_name, outputs, table_name, fn_name, log_group),
    )
    legs.verdict()


_EVIDENCE_CAP = 120
_HEADLINE_CAP = 280


def _one_line(text: str, cap: int = _EVIDENCE_CAP) -> str:
    """Collapse to a single line. Load-bearing: a leg's evidence must not be able to introduce a
    newline, or IT becomes the last line of the detail and displaces the summary _err_line reads."""
    flat = " ".join(str(text).split())
    return flat[:cap]


class _Legs:
    """One PASS / FAIL / BLOCKED verdict per workflow leg, raised ONCE at the end.

    The summary is the LAST line of the message on purpose -- see (a) above.
    """

    def __init__(self, ctx, total: int) -> None:
        self._ctx = ctx
        self._total = total
        self._rows: list[tuple[str, str, str]] = []
        #: Legs that FAILED. Drives the final raise.
        self._failed: set[str] = set()
        #: Legs that did not PASS -- failed OR blocked. Drives `requires` gating, and it must be a
        #: SEPARATE set from `_failed`: gating on `_failed` alone means a leg whose prerequisite was
        #: BLOCKED (not failed) still runs, against state the skipped leg never produced. That turns
        #: one upstream break into a cascade of misleading FAILs two hops down, which is exactly what
        #: BLOCKED exists to prevent. Keeping both sets also means `requires` names the IMMEDIATE
        #: prerequisite; the transitive closure falls out for free.
        self._not_passed: set[str] = set()

    def _record(self, name: str, verdict: str, evidence: str) -> None:
        self._rows.append((name, verdict, evidence))
        # Printed as it happens so a green run still says which legs it actually proved, and so a
        # run killed by the budget leaves a trail the summary never got to emit.
        print(f"[leg {len(self._rows)}/{self._total}] {verdict:7} {name}: {evidence}", flush=True)

    def step(self, name: str, fn, *, requires: tuple[str, ...] = ()):
        """Run leg *name*; record BLOCKED when a prerequisite already failed.

        BLOCKED rather than FAIL keeps one broken hop from being reported again as a failure of
        every downstream leg.

        `requires` names the IMMEDIATE prerequisite only -- gating on `_not_passed` rather than
        `_failed` propagates BLOCKED transitively on its own.
        """
        blocked_by = [r for r in requires if r in self._not_passed]
        if blocked_by:
            self._not_passed.add(name)
            self._record(name, "BLOCKED", f"requires {','.join(blocked_by)}")
            return None
        try:
            evidence = fn()
        except AssertionError:
            raise
        except BaseException as exc:  # noqa: BLE001 -- recorded, then re-raised in aggregate
            self._failed.add(name)
            self._not_passed.add(name)
            self._record(name, "FAIL", _one_line(exc))
            return None
        self._record(name, "PASS", _one_line(evidence if evidence is not None else "ok"))
        return evidence

    def hard(self, name: str, fn):
        """A leg with nothing gradeable downstream (deploy, bootstrap): raise immediately rather
        than reporting N derived failures for a stack that never came up."""
        try:
            evidence = fn()
        except AssertionError:
            raise
        except BaseException as exc:  # noqa: BLE001
            self._record(name, "FAIL", _one_line(exc))
            raise AssertionError(self._summary(name, _one_line(exc))) from exc
        self._record(name, "PASS", _one_line(evidence if evidence is not None else "ok"))
        return evidence

    def never_reached(self, what: str, waited_s: float):
        """Fail for a state the target accepted and never reached."""
        raise AssertionError(f"{what}; not reached after {waited_s:.0f}s of polling")

    def _summary(self, headline_leg: str, headline_evidence: str) -> str:
        n_pass = sum(1 for _, v, _ in self._rows if v == "PASS")
        cells = " ".join(f"{n}={v}" for n, v, _ in self._rows)
        # The cells are truncated, NEVER the headline: the headline is the only thing _err_line
        # keeps, so it must survive intact.
        head = _one_line(f"WORKFLOW FAILED at {headline_leg}: {headline_evidence}", _HEADLINE_CAP)
        return f"LEGS {n_pass}/{self._total} PASS | {cells[:900]}\n{head}"

    def verdict(self) -> None:
        """Raise once if any leg failed. Call as the LAST statement of run()."""
        n_pass = sum(1 for _, v, _ in self._rows if v == "PASS")
        print(f"[legs] {n_pass}/{self._total} PASS", flush=True)
        if not self._failed:
            return
        leg, _, evidence = next(r for r in self._rows if r[1] == "FAIL")
        raise AssertionError(self._summary(leg, evidence))


_XSVC_PREFIX = "sim2real-xsvc-"
_MANAGED_TAG_KEY = "sim2real:managed"
_UPDATE_TERMINAL = {
    "UPDATE_COMPLETE",
    "UPDATE_FAILED",
    "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_ROLLBACK_FAILED",
}


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _xsvc_resource_tags() -> dict[str, str]:
    return {_MANAGED_TAG_KEY: "true", "sim2real:prefix": _XSVC_PREFIX.rstrip("-")}


def _xsvc_tags_kv() -> list[dict[str, str]]:
    return [{"Key": k, "Value": v} for k, v in _xsvc_resource_tags().items()]


def _xname(ctx: Any, kind: str) -> str:
    return ctx.unique_name(f"{_XSVC_PREFIX}{kind}-")


def _delete_stack_and_wait(ctx, stack_name: str) -> None:
    cfn = ctx.client("cloudformation")
    cfn.delete_stack(StackName=stack_name)

    def _status():
        try:
            return cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "StackNotFoundException" and not (
                err["Code"] == "ValidationError" and "does not exist" in err.get("Message", "")
            ):
                raise
            return 'GONE'

    _poll_until(
        _status,
        lambda s: s in {"DELETE_COMPLETE", "GONE"},
        timeout_s=120,
        interval_s=5.0,
        description=f"delete stack {stack_name}",
    )


def _deploy_cfn(ctx, template, *, stack_name=None, parameters=None, capabilities=None, timeout_s=300.0) -> dict[str, Any]:
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    name = stack_name or _xname(ctx, "stk")
    template_body = template.read_text() if isinstance(template, Path) else template
    kwargs: dict[str, Any] = {
        "StackName": name,
        "TemplateBody": template_body,
        "Tags": _xsvc_tags_kv(),
        "Capabilities": capabilities or ["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM"],
    }
    if parameters:
        kwargs["Parameters"] = [{"ParameterKey": k, "ParameterValue": v} for k, v in parameters.items()]
    stack_id = cfn.create_stack(**kwargs)["StackId"]
    ctx.on_cleanup(lambda: _delete_stack_and_wait(ctx, name))
    _poll_until(
        lambda: cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"],
        lambda s: s in {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"},
        timeout_s=timeout_s,
        interval_s=5.0,
        description=f"CFN stack {name}",
    )
    stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
    if stack["StackStatus"] != "CREATE_COMPLETE":
        raise AssertionError(f"Stack {name} ended in {stack['StackStatus']}")
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    return {"stack_name": name, "stack_id": stack_id, "outputs": outputs}


def _swallow(fn):
    """Run fn(), swallowing any exception (best-effort teardown step)."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in (
            "ResourceNotFoundException",
            "TableNotFoundException",
        ):
            raise


def _stack_status(cfn, name: str) -> str:
    try:
        return cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
    except ClientError:
        return "GONE"


def _delete_stack_deadline(ctx, name: str, *, timeout_s: float) -> None:
    """delete_stack + a LONGER wait than the 120s the shared helper allows, reporting rather than
    raising, so a stack still DELETE_IN_PROGRESS at that ceiling is waited out."""
    cfn = ctx.client("cloudformation")
    try:
        if _stack_status(cfn, name) == "GONE":
            return
        cfn.delete_stack(StackName=name)
        final = _poll_until(
            lambda: _stack_status(cfn, name),
            lambda s: s in {"DELETE_COMPLETE", "GONE", "DELETE_FAILED"},
            timeout_s=timeout_s,
            interval_s=5.0,
            description=f"delete stack {name}",
        )
        if final == "DELETE_FAILED":
            raise RuntimeError(
                f"stack {name} ended DELETE_FAILED — its resources are stranded"
            )
    except Exception as exc:  # noqa: BLE001 - only a not-found is tolerated
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if (
            not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(
                f"stack {name} teardown failed: {type(exc).__name__}: {exc}"
            ) from exc


def _stage_url(ctx, outputs: dict[str, str], stage: str = "live") -> str:
    """The invoke URL of the stack's REST API stage, resolved for the target under test."""
    return ctx.rest_api_url(outputs["ApiId"], stage)


def _error_of(fn, what: str) -> tuple[str, str]:
    """The ``(code, message)`` of the refusal ``fn`` raises; a success raises."""
    try:
        fn()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        return error.get("Code", ""), error.get("Message", "")
    raise AssertionError(f"{what}: the call SUCCEEDED; expected a refusal")


def _utc(epoch: float):
    return datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc)


def _stack_resources(ctx, stack_name: str) -> list[dict]:
    cfn = ctx.client("cloudformation")
    out: list[dict] = []
    token = None
    while True:
        kwargs: dict[str, Any] = {"StackName": stack_name}
        if token:
            kwargs["NextToken"] = token
        page = cfn.list_stack_resources(**kwargs)
        out.extend(page["StackResourceSummaries"])
        token = page.get("NextToken")
        if not token:
            return out


def _physical_ids(ctx, stack_name: str) -> dict[str, str]:
    return {
        r["LogicalResourceId"]: r.get("PhysicalResourceId", "")
        for r in _stack_resources(ctx, stack_name)
    }


def _http(url: str, *, method="GET", body=None, timeout_s=20.0):
    """(status, text) for a plain request. An HTTP error STATUS is returned rather than raised, so a
    502 from the integration is an observation; a transport failure returns (None, reason)."""
    data = json.dumps(body).encode() if body is not None else None
    headers = {"User-Agent": "sim2real-xsvc", "Content-Type": "application/json"}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, ConnectionError, TimeoutError) as exc:  # retried by the caller
        return None, f"{type(exc).__name__}: {exc}"


def _log_messages(ctx, group: str) -> list[str]:
    """Every log message in the group, across streams (filter_log_events, matched in Python)."""
    logs = ctx.client("logs")
    out: list[str] = []
    token = None
    while True:
        kwargs: dict[str, Any] = {"logGroupName": group, "limit": 200}
        if token:
            kwargs["nextToken"] = token
        try:
            page = logs.filter_log_events(**kwargs)
        except ClientError:
            return out
        out.extend(e.get("message", "") for e in page.get("events", []))
        token = page.get("nextToken")
        if not token or len(out) >= 2000:
            return out


def _json_lines(messages: list[str]) -> list[dict]:
    parsed = []
    for m in messages:
        text = m.strip()
        if not text.startswith("{"):
            continue
        try:
            doc = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(doc, dict):
            parsed.append(doc)
    return parsed


def _resource_drifts(ctx, stack: str) -> list[dict]:
    cfn = ctx.client("cloudformation")
    out: list[dict] = []
    token = None
    while True:
        kwargs: dict[str, Any] = {"StackName": stack}
        if token:
            kwargs["NextToken"] = token
        page = cfn.describe_stack_resource_drifts(**kwargs)
        out.extend(page.get("StackResourceDrifts", []))
        token = page.get("NextToken")
        if not token:
            return out


def _detect_drift(ctx, stack: str, *, timeout_s=900.0) -> dict:
    cfn = ctx.client("cloudformation")
    detection_id = cfn.detect_stack_drift(StackName=stack)["StackDriftDetectionId"]
    detection = _poll_until(
        lambda: cfn.describe_stack_drift_detection_status(StackDriftDetectionId=detection_id),
        lambda d: d["DetectionStatus"] != "DETECTION_IN_PROGRESS",
        timeout_s=timeout_s,
        interval_s=5.0,
        description=f"drift detection for {stack}",
    )
    assert detection["DetectionStatus"] == "DETECTION_COMPLETE", (
        f"drift detection did not complete: {detection!r}"
    )
    return detection


# ---- legs ----------------------------------------------------------------------------------------


def _assert_transform_expanded(ctx, stack_name, outputs, table_name, fn_name) -> str:
    """Every concrete resource the macro owed, asserted through the service that owns it."""
    resources = _stack_resources(ctx, stack_name)
    types = {r["ResourceType"] for r in resources}
    missing = [t for t in _EXPANDED_TYPES if t not in types]
    assert not missing, (
        f"the SAM transform did not synthesize {missing}; the deployed stack holds {sorted(types)}"
    )
    survivors = sorted(t for t in types if t.startswith("AWS::Serverless::"))
    assert not survivors, f"AWS::Serverless::* types survived into the deployed stack: {survivors}"

    # Exactly one stage, bound to a deployment that exists. OpenApiVersion suppresses SAM's legacy
    # extra "Stage" stage, so "one" is the contract rather than an accident.
    apigw = ctx.client("apigateway")
    api_id = outputs["ApiId"]
    stages = apigw.get_stages(restApiId=api_id)["item"]
    names = sorted(s["stageName"] for s in stages)
    assert names == [outputs["StageNameOut"]], (
        f"expected exactly the {outputs['StageNameOut']!r} stage, got {names}"
    )
    deployment_ids = {d["id"] for d in apigw.get_deployments(restApiId=api_id)["items"]}
    assert stages[0]["deploymentId"] in deployment_ids, (
        f"the stage points at deployment {stages[0]['deploymentId']!r}, which API Gateway does not "
        f"list ({sorted(deployment_ids)})"
    )
    resources_by_path = {r["path"]: r for r in apigw.get_resources(restApiId=api_id)["items"]}
    for path in ("/orders", "/orders/{orderId}"):
        assert path in resources_by_path, (
            f"the transform did not create the {path} resource from the function's Api events: "
            f"{sorted(resources_by_path)}"
        )

    # The Lambda permission the transform invented, read off the FUNCTION's resource policy.
    policy = json.loads(ctx.client("lambda").get_policy(FunctionName=fn_name)["Policy"])
    apigw_statements = [
        s
        for s in policy["Statement"]
        if (s.get("Principal") or {}).get("Service") == "apigateway.amazonaws.com"
    ]
    assert apigw_statements, f"no apigateway.amazonaws.com statement on the function: {policy!r}"
    assert any(
        api_id in json.dumps(s.get("Condition") or {}) for s in apigw_statements
    ), f"the invoke permission is not scoped to {api_id}: {apigw_statements!r}"

    # The execution role the transform invented, and the policy TEMPLATE it expanded into it.
    role_arn = ctx.client("lambda").get_function_configuration(FunctionName=fn_name)["Role"]
    role_name = role_arn.rsplit("/", 1)[-1]
    iam = ctx.client("iam")
    inline = iam.list_role_policies(RoleName=role_name)["PolicyNames"]
    assert inline, f"the generated role {role_name} carries no inline policy"
    documents = json.dumps(
        [iam.get_role_policy(RoleName=role_name, PolicyName=p)["PolicyDocument"] for p in inline]
    )
    assert "dynamodb:PutItem" in documents, (
        f"DynamoDBCrudPolicy did not expand into dynamodb:PutItem: {documents[:400]}"
    )
    assert table_name in documents, (
        f"the expanded policy is not scoped to {table_name}: {documents[:400]}"
    )

    # ::SimpleTable really became a table with the declared key.
    described = ctx.client("dynamodb").describe_table(TableName=table_name)["Table"]
    assert described["KeySchema"] == [{"AttributeName": "pk", "KeyType": "HASH"}], described["KeySchema"]
    assert outputs["TableNameOut"] == table_name, outputs["TableNameOut"]
    return f"expanded {len(_EXPANDED_TYPES)} types, 1 stage, permission scoped to {api_id}"


def _assert_api_writes_and_reads(ctx, outputs, table_name, marker, state) -> str:
    """A real HTTPS request through the deployed stage writes a row, and the row is read back both
    through the API and through DynamoDB's own API."""
    url = _stage_url(ctx, outputs)
    order_id = _xname(ctx, "order")
    state["order_id"] = order_id
    status, text = _poll_until(
        lambda: _http(f"{url}/orders", method="POST", body={"orderId": order_id, "note": "first"}),
        lambda r: r[0] == 200,
        timeout_s=300.0,
        interval_s=10.0,
        description=f"POST {url}/orders answered 200",
    )
    body = json.loads(text)
    assert body["orderId"] == order_id, body
    assert body["marker"] == marker, body

    item = _poll_until(
        lambda: ctx.client("dynamodb")
        .get_item(TableName=table_name, Key={"pk": {"S": order_id}}, ConsistentRead=True)
        .get("Item"),
        lambda i: bool(i),
        timeout_s=120.0,
        interval_s=5.0,
        description=f"row {order_id} in {table_name}",
    )
    assert item["note"] == {"S": "first"}, item
    assert item["marker"] == {"S": marker}, item

    get_status, get_text = _http(f"{url}/orders/{order_id}")
    assert get_status == 200, (get_status, get_text)
    read = json.loads(get_text)
    assert read["orderId"] == order_id and read["note"] == "first", read
    return f"POST/GET {order_id} through the stage, row present"


def _assert_structured_line(ctx, log_group: str, state) -> str:
    """The DECLARED log group (not one Lambda invented) holds the structured line the metric filter
    keys on, with the retention the template asked for."""
    groups = ctx.client("logs").describe_log_groups(logGroupNamePrefix=log_group).get("logGroups", [])
    declared = [g for g in groups if g["logGroupName"] == log_group]
    assert declared, f"the template's AWS::Logs::LogGroup {log_group} does not exist"
    assert declared[0].get("retentionInDays") == 7, declared[0]
    docs = _poll_until(
        lambda: [
            d
            for d in _json_lines(_log_messages(ctx, log_group))
            if d.get("event") == "order.written" and d.get("orderId") == state["order_id"]
        ],
        lambda ds: bool(ds),
        timeout_s=240.0,
        interval_s=10.0,
        description=f"order.written line for {state['order_id']}",
    )
    line = docs[0]
    assert line.get("requestId"), line
    return f"order.written line for {line['orderId']}"


def _assert_metric_filter_datapoint(ctx, namespace, metric_name, legs) -> str:
    """The AWS::Logs::MetricFilter turns the structured line into a real metric datapoint -- the
    log-to-metric hop, which no control-plane read can confirm."""
    started = time.monotonic()
    deadline = 420.0
    total = 0.0
    while time.monotonic() - started < deadline:
        now = time.time()
        points = ctx.client("cloudwatch").get_metric_statistics(
            Namespace=namespace,
            MetricName=metric_name,
            StartTime=_utc(now - 1800),
            EndTime=_utc(now + 120),
            Period=60,
            Statistics=["Sum"],
        )["Datapoints"]
        total = sum(p["Sum"] for p in points)
        if total >= 1:
            return f"{namespace}/{metric_name} Sum={total}"
        time.sleep(20)
    legs.never_reached(
        f"metric filter never produced a datapoint for {namespace}/{metric_name}",
        time.monotonic() - started,
    )
    return ""


def _assert_alarm_leaves_insufficient_data(ctx, alarm_name: str, legs) -> str:
    """The declared alarm crosses INSUFFICIENT_DATA -> ALARM off the metric-filter metric, and
    CloudWatch's own history records the transition rather than only the current state."""
    cw = ctx.client("cloudwatch")
    started = time.monotonic()
    deadline = 480.0
    current = None
    while time.monotonic() - started < deadline:
        alarms = cw.describe_alarms(AlarmNames=[alarm_name])["MetricAlarms"]
        assert alarms, f"alarm {alarm_name} does not exist"
        current = alarms[0]["StateValue"]
        if current == "ALARM":
            break
        time.sleep(15)
    if current != "ALARM":
        legs.never_reached(
            f"alarm {alarm_name} stayed in {current!r} although the metric filter reported a match",
            time.monotonic() - started,
        )
    items = cw.describe_alarm_history(
        AlarmName=alarm_name, HistoryItemType="StateUpdate", MaxRecords=100
    )["AlarmHistoryItems"]
    assert items, f"no StateUpdate history for {alarm_name}"
    pairs = []
    for item in reversed(items):
        try:
            data = json.loads(item["HistoryData"])
        except (json.JSONDecodeError, KeyError, ValueError):
            continue
        pairs.append(
            (
                (data.get("oldState") or {}).get("stateValue"),
                (data.get("newState") or {}).get("stateValue"),
            )
        )
    assert pairs and pairs[0][0] == "INSUFFICIENT_DATA", (
        f"the alarm's first transition must come out of INSUFFICIENT_DATA: {pairs}"
    )
    assert any(new == "ALARM" for _, new in pairs), pairs
    return f"INSUFFICIENT_DATA->ALARM ({len(pairs)} transition(s))"


def _assert_update_modifies_not_replaces(ctx, stack_name, params, outputs, table_name, fn_name, state) -> str:
    """A second apply changes only an environment variable. The function must be MODIFIED, not
    replaced, and the table -- which the update never mentions -- must keep the row written before it,
    which is the assertion a physical-id comparison alone cannot make."""
    cfn = ctx.client("cloudformation")
    before = _physical_ids(ctx, stack_name)
    cfn.update_stack(
        StackName=stack_name,
        TemplateBody=(DEPLOYMENTS / _SAM_TEMPLATE).read_text(),
        Parameters=[
            {"ParameterKey": k, "ParameterValue": v}
            for k, v in dict(params, EnvMarker="marker-b").items()
        ],
        Capabilities=["CAPABILITY_AUTO_EXPAND", "CAPABILITY_IAM", "CAPABILITY_NAMED_IAM"],
    )
    final = _poll_until(
        lambda: _stack_status(cfn, stack_name),
        lambda s: s in _UPDATE_TERMINAL,
        timeout_s=900.0,
        interval_s=10.0,
        description=f"update stack {stack_name}",
    )
    assert final == "UPDATE_COMPLETE", f"the update ended {final!r}"
    after = _physical_ids(ctx, stack_name)
    for logical in ("Writer", "Items", "OrdersApi", "WriterLogGroup"):
        assert after[logical] == before[logical], (
            f"{logical} was replaced by an in-place property change: {before[logical]!r} -> "
            f"{after[logical]!r}"
        )
    env = ctx.client("lambda").get_function_configuration(FunctionName=fn_name)["Environment"][
        "Variables"
    ]
    assert env["ENV_MARKER"] == "marker-b", env

    kept = ctx.client("dynamodb").get_item(
        TableName=table_name, Key={"pk": {"S": state["order_id"]}}, ConsistentRead=True
    ).get("Item")
    assert kept and kept["marker"] == {"S": "marker-a"}, (
        f"the row written before the update did not survive it: {kept!r}"
    )

    order_id = _xname(ctx, "order2")
    status, text = _poll_until(
        lambda: _http(
            f"{_stage_url(ctx, outputs)}/orders", method="POST", body={"orderId": order_id, "note": "second"}
        ),
        lambda r: r[0] == 200,
        timeout_s=300.0,
        interval_s=10.0,
        description="POST after the update answered 200",
    )
    assert json.loads(text)["marker"] == "marker-b", text
    return "Writer modified in place, table row kept, stage still writes with marker-b"


def _assert_drift_reports_retention_write(ctx, stack_name: str, log_group: str) -> str:
    """The retention is written through CloudWatch Logs, never through CloudFormation, so the drift
    verdict has to be computed against the template. The table is the barrier: a target that drifts a
    whole stack when one resource changes reports DRIFTED here too."""
    ctx.client("logs").put_retention_policy(logGroupName=log_group, retentionInDays=30)
    detection = _detect_drift(ctx, stack_name)
    drifts = {d["LogicalResourceId"]: d for d in _resource_drifts(ctx, stack_name)}

    group = drifts.get("WriterLogGroup")
    assert group, f"drift reported nothing for WriterLogGroup: {sorted(drifts)}"
    assert group["StackResourceDriftStatus"] == "MODIFIED", (
        f"an out-of-band PutRetentionPolicy must make the log group MODIFIED, got {group!r}"
    )
    diffs = [
        d
        for d in (group.get("PropertyDifferences") or [])
        if d.get("PropertyPath", "").endswith("/RetentionInDays")
    ]
    assert diffs, f"no PropertyDifference for /RetentionInDays: {group.get('PropertyDifferences')!r}"
    assert str(diffs[0]["ExpectedValue"]) == "7", diffs[0]
    assert str(diffs[0]["ActualValue"]) == "30", diffs[0]

    table = drifts.get("Items")
    assert table and table["StackResourceDriftStatus"] == "IN_SYNC", (
        f"the untouched table must stay IN_SYNC, got {table!r}"
    )
    assert detection["StackDriftStatus"] == "DRIFTED", detection
    return "WriterLogGroup MODIFIED /RetentionInDays 7->30, Items IN_SYNC"


def _assert_missing_write_policy_denies(ctx) -> str:
    """The transform still expands; one dynamodb action is missing from what it expanded.

    The specific denial is `dynamodb:PutItem` named in the function's own log stream, and the
    effect-absent is the table asserted EMPTY through DynamoDB. The API's status alone would not
    separate a denied write from a broken integration, and a 200 with no row would look identical to
    an emulator that ignores the generated role.
    """
    table_name = _xname(ctx, "denyitems")
    fn_name = _xname(ctx, "denywriter")
    api_name = _xname(ctx, "denyapi")
    log_group = f"/aws/lambda/{fn_name}"
    ctx.on_cleanup(lambda: _swallow(lambda: ctx.client("dynamodb").delete_table(TableName=table_name)))
    ctx.on_cleanup(
        lambda: _swallow(lambda: ctx.client("logs").delete_log_group(logGroupName=log_group))
    )
    stack = _deploy_cfn(
        ctx,
        (DEPLOYMENTS / _BROKEN_TEMPLATE).read_text(),
        parameters={
            "TableName": table_name,
            "FunctionName": fn_name,
            "ApiName": api_name,
            "StageName": "live",
            "EnvMarker": "denied",
        },
        capabilities=["CAPABILITY_AUTO_EXPAND", "CAPABILITY_IAM", "CAPABILITY_NAMED_IAM"],
        timeout_s=900.0,
    )
    ctx.on_cleanup(lambda: _delete_stack_deadline(ctx, stack["stack_name"], timeout_s=900.0))

    order_id = _xname(ctx, "denyorder")
    status, text = _poll_until(
        lambda: _http(
            f"{_stage_url(ctx, stack['outputs'])}/orders",
            method="POST",
            body={"orderId": order_id, "note": "denied"},
        ),
        lambda r: r[0] is not None,
        timeout_s=300.0,
        interval_s=10.0,
        description="POST to the denied stage answered at all",
    )
    assert status in {500, 502}, (
        f"a handler whose PutItem is denied cannot answer {status}: {text[:200]!r}"
    )
    denied = _poll_until(
        lambda: [
            m
            for m in _log_messages(ctx, log_group)
            if "dynamodb:PutItem" in m and ("AccessDenied" in m or "not authorized" in m)
        ],
        lambda ms: bool(ms),
        timeout_s=300.0,
        interval_s=10.0,
        description=f"AccessDenied on dynamodb:PutItem in {log_group}",
    )
    item = ctx.client("dynamodb").get_item(
        TableName=table_name, Key={"pk": {"S": order_id}}, ConsistentRead=True
    ).get("Item")
    assert not item, (
        f"the write was denied and the table still holds the row: {item!r}"
    )
    written = [
        d for d in _json_lines(_log_messages(ctx, log_group)) if d.get("event") == "order.written"
    ]
    assert not written, f"the handler logged a write it was not permitted to make: {written!r}"
    return f"status {status}, denial names dynamodb:PutItem, table empty ({_one_line(denied[0], 50)})"


def _assert_teardown_stops_serving(ctx, stack_name, outputs, table_name, fn_name, log_group) -> str:
    """After delete_stack the synthesized RestApi, function, table and log group are gone."""
    cfn = ctx.client("cloudformation")
    cfn.delete_stack(StackName=stack_name)
    final = _poll_until(
        lambda: _stack_status(cfn, stack_name),
        lambda s: s in {"DELETE_COMPLETE", "GONE", "DELETE_FAILED"},
        timeout_s=900.0,
        interval_s=10.0,
        description=f"delete stack {stack_name}",
    )
    assert final in {"DELETE_COMPLETE", "GONE"}, f"stack delete ended {final!r}"

    api_id = outputs["ApiId"]
    got = _error_of(
        lambda: ctx.client("apigateway").get_rest_api(restApiId=api_id),
        "the RestApi the transform created must be gone",
    )
    assert got == (
        "NotFoundException",
        f"Invalid API identifier specified {ctx.account}:{api_id}",
    ), f"the RestApi the transform created must be gone: {got!r}"
    got = _error_of(
        lambda: ctx.client("lambda").get_function(FunctionName=fn_name),
        "the function must be gone",
    )
    assert got == (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}",
    ), f"the function must be gone: {got!r}"
    got = _error_of(
        lambda: ctx.client("dynamodb").describe_table(TableName=table_name),
        "the SimpleTable must be gone",
    )
    assert got == (
        "ResourceNotFoundException",
        f"Requested resource not found: Table: {table_name} not found",
    ), f"the SimpleTable must be gone: {got!r}"
    groups = [
        g["logGroupName"]
        for g in ctx.client("logs").describe_log_groups(logGroupNamePrefix=log_group).get("logGroups", [])
    ]
    assert log_group not in groups, f"log group {log_group} outlived its stack"
    return f"stack {final}, api/function/table/log-group gone"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

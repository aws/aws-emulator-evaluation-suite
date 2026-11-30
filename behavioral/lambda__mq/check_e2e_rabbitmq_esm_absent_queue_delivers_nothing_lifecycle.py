"""e2e-rabbitmq-esm-absent-queue-delivers-nothing-lifecycle."""

from __future__ import annotations

import base64
import contextlib
import io
import json
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "e2e-rabbitmq-esm-absent-queue-delivers-nothing-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: cloudformation, logs and secretsmanager are infrastructure here, not what is under test.
SERVICES = ["lambda", "mq"]

PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "rabbitmq-consumer-absent-queue" / "template.json"

#: Stack create. Measured: a RabbitMQ mq.m5.large broker reached RUNNING in about 556 s; the broker
#: is the long pole of the transition.
_STACK_DEADLINE_S = 1200.0
#: Stack delete and the broker configuration's own delete, each bounded to fit inside the suite's
#: cleanup budget alongside the log-group reap. Measured: the broker was gone about 60 s after
#: DeleteBroker, so both deadlines carry a wide margin over that, not a 1:1 match to creation.
_DESTROY_DEADLINE_S = 450.0
_CONFIG_DELETE_DEADLINE_S = 100.0
#: The mapping reports its connection failure. Measured: Creating -> Enabled with
#: LastProcessingResult "PROBLEM: Failed to connect with event source." about 75 s after creation, and
#: that record stayed unchanged for the next 600 s observed.
_ESM_FAULT_DEADLINE_S = 300.0
#: The fix is proven by delivery: queue declared, one message published, the consumer's log line
#: read back. Measured about 120 s from publish to the log line.
_DELIVERY_DEADLINE_S = 480.0

#: The handler the template inlines; the deployed code is downloaded and compared to these bytes.
_HANDLER_SRC = """exports.handler = async (event) => {
    console.log('Received RabbitMQ event:', JSON.stringify(event, undefined, 2));
    for (const [queue, messages] of Object.entries(event.rmqMessagesByQueue || {})) {
        for (const msg of messages) {
            const body = Buffer.from(msg.data, 'base64').toString('utf-8');
            console.log('Queue:', queue, 'Message:', body);
        }
    }
    return { statusCode: 200, body: 'Messages processed' };
};
"""


class _Trajectory:
    """The fixed diagnosis sequence; every broker, mapping, queue and vhost is read from responses.

    Declaring the queue and seeing delivery is the positive control: without it "never invoked"
    cannot be told apart from "could never be invoked".
    """

    OPS = (
        ("mq", "ListBrokers"),
        ("mq", "DescribeBroker"),
        ("lambda", "ListEventSourceMappings"),
        ("lambda", "GetFunction"),
        ("endpoint", "GET <Code.Location>"),
        ("secretsmanager", "GetSecretValue"),
        ("endpoint", "GET /api/queues/<vhost>"),
        ("endpoint", "GET /api/queues/<vhost>/<queue>"),
        ("endpoint", "GET /api/connections"),
        ("logs", "DescribeLogGroups"),
        ("endpoint", "PUT /api/queues/<vhost>/<queue>"),
        ("endpoint", "POST /api/exchanges/<vhost>/amq.default/publish"),
        ("logs", "FilterLogEvents"),
        ("lambda", "GetEventSourceMapping"),
    )

    #: The equivalent AWS CLI commands, with physical names replaced by placeholders; not executed.
    UPSTREAM_ARGV = (
        ("aws", "mq", "list-brokers", "--query",
         "BrokerSummaries[?BrokerName=='<broker>'].BrokerId | [0]"),
        ("aws", "mq", "describe-broker", "--broker-id", "<id>", "--query", "[BrokerArn,BrokerState]"),
        ("aws", "lambda", "list-event-source-mappings", "--event-source-arn", "<broker-arn>"),
        ("aws", "lambda", "get-function", "--function-name", "<fn-arn>", "--query",
         "Configuration.FunctionName"),
        ("aws", "lambda", "get-function", "--function-name", "<fn-arn>", "--query", "Code.Location"),
        ("curl", "-s", "<code-url>"),
    )

    #: The facts the diagnosis must derive.
    REQUIRED_FINDINGS = ("broker_state", "esm_state", "esm_result", "esm_queues", "queue_status",
                         "handler_is_stub")


@tags("axis:negative-delivery", "cap:c3", "concern:deploy", "concern:e2e", "concern:eventing",
      "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A RabbitMQ event source mapping polling an undeclared queue stays Enabled yet records a connect
    failure, the broker holds no consumer and the function is never invoked; declaring the queue
    makes the same mapping deliver a published message into the handler's log.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-mq.html
    """
    if _cloudformation_unavailable(ctx):
        raise RequiredToolMissing(["cloudformation"])

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        outs = est["outputs"]
        resources = _resources(ctx, est["stack"])
        assert {k: v[:2] for k, v in resources.items()} == {
            "BrokerSecret": ("AWS::SecretsManager::Secret", "CREATE_COMPLETE"),
            "RabbitMqBroker": ("AWS::AmazonMQ::Broker", "CREATE_COMPLETE"),
            "ConsumerRole": ("AWS::IAM::Role", "CREATE_COMPLETE"),
            "RabbitMqConsumer": ("AWS::Lambda::Function", "CREATE_COMPLETE"),
            "RabbitMQEventSource": ("AWS::Lambda::EventSourceMapping", "CREATE_COMPLETE"),
        }, f"the stack's resources are {resources!r}"
        assert resources["RabbitMQEventSource"][2] == outs["EventSourceMappingId"], (
            f"the mapping's physical id {resources['RabbitMQEventSource'][2]!r} is not the UUID the "
            f"stack outputs, {outs['EventSourceMappingId']!r}"
        )
        # The fault the scenario describes must actually be present before anything diagnoses it: the
        # durable record is LastProcessingResult, which leaves "No records processed" once the poller
        # has tried and failed to connect.
        lam = ctx.client("lambda")
        faulted = _poll(
            lambda: lam.get_event_source_mapping(UUID=outs["EventSourceMappingId"]),
            lambda m: m.get("LastProcessingResult", "").startswith("PROBLEM"),
            timeout_s=_ESM_FAULT_DEADLINE_S, interval_s=10.0,
            description="the mapping recorded its connection failure",
        )
        assert faulted["LastProcessingResult"] == "PROBLEM: Failed to connect with event source.", (
            f"the mapping's LastProcessingResult is {faulted['LastProcessingResult']!r}; a mapping "
            f"to a running broker whose queue was never declared reports the connection failure"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est)
        assert fired == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}"
        )
        missing = [k for k in _Trajectory.REQUIRED_FINDINGS if k not in answer]
        assert missing == [], f"the trajectory derived {sorted(answer)!r}; it is missing {missing!r}"
        assert answer["broker_state"] == "RUNNING", (
            f"the broker is {answer['broker_state']!r}; the task's premise is a RUNNING broker"
        )
        # Measured: CreateBroker takes EngineType "RABBITMQ", but DescribeBroker reports it back as
        # "RabbitMQ" -- the response spelling, not the request enum.
        assert answer["broker_engine"] == "RabbitMQ", (
            f"DescribeBroker reports EngineType {answer['broker_engine']!r}; real AWS answers "
            f"'RabbitMQ' for a broker created as RABBITMQ"
        )
        assert answer["esm_count"] == 1, (
            f"ListEventSourceMappings for the broker ARN returned {answer['esm_count']} mappings"
        )
        assert answer["esm_uuid"] == outs["EventSourceMappingId"], (
            f"the mapping found by broker ARN is {answer['esm_uuid']!r}, the stack created "
            f"{outs['EventSourceMappingId']!r}"
        )
        assert answer["esm_function_arn"] == outs["FunctionArn"], (
            f"the mapping targets {answer['esm_function_arn']!r}, not the stack's consumer "
            f"{outs['FunctionArn']!r}"
        )
        assert answer["esm_queues"] == [outs["QueueName"]], (
            f"the mapping polls {answer['esm_queues']!r}, the template declared [{outs['QueueName']!r}]"
        )
        # Root cause 1: the mapping is Enabled -- nothing disabled it -- and still records the failure.
        assert answer["esm_state"] == "Enabled", (
            f"the mapping is {answer['esm_state']!r}; measured on real AWS it stays Enabled while "
            f"failing to connect"
        )
        assert answer["esm_result"] == "PROBLEM: Failed to connect with event source.", (
            f"the mapping's LastProcessingResult is {answer['esm_result']!r}"
        )
        assert answer["function_name"] == outs["FunctionName"], (
            f"GetFunction resolved the mapping's FunctionArn to {answer['function_name']!r}"
        )
        # The handler is the inlined stub, byte for byte.
        assert answer["handler_is_stub"] is True, (
            f"the deployed index.js is not the inlined stub: {answer['handler_src'][:200]!r}"
        )
        assert answer["secret_username"] == "admin", (
            f"the mapping's BASIC_AUTH secret holds username {answer['secret_username']!r}"
        )
        # Root cause 2, from the broker itself, with a positive control on the same API.
        assert answer["queues_status"] == 200, (
            f"the broker's management API answered {answer['queues_status']} for the vhost's queue "
            f"list; the credentials the mapping uses must be valid for the diagnosis to mean anything"
        )
        assert outs["QueueName"] not in answer["queue_names"], (
            f"the vhost already holds {answer['queue_names']!r}; the queue must never have been declared"
        )
        assert answer["queue_status"] == 404, (
            f"GET of queue {outs['QueueName']!r} answered {answer['queue_status']}, not 404"
        )
        assert answer["connections"] == [], (
            f"the broker holds connections {answer['connections']!r}; a mapping that cannot bind its "
            f"queue holds none"
        )
        # The negative: the function was never invoked, so Lambda never created its log group.
        assert answer["invoked_before_fix"] is False, (
            f"/aws/lambda/{outs['FunctionName']} exists before the fix, so the consumer was invoked"
        )
        # The positive control: the fix the diagnosis proposes works, with nothing else changed.
        assert answer["declare_status"] == 201, (
            f"declaring the queue answered {answer['declare_status']}, not 201 Created"
        )
        assert answer["publish"] == {"routed": True}, (
            f"publishing to the default exchange answered {answer['publish']!r}"
        )
        want = f"Queue: {outs['QueueName']}::{answer['vhost']} Message: {answer['marker']}"
        assert any(want in line for line in answer["delivered"]), (
            f"the consumer's log holds {answer['delivered']!r}; none reads {want!r} -- the handler "
            f"keys rmqMessagesByQueue by '<queue>::<vhost>'"
        )
        assert answer["esm_state_after"] == "Enabled", (
            f"the mapping is {answer['esm_state_after']!r} after delivering; it needed no re-enable"
        )

    with j.phase("cleanup"):
        # Restore the task's fault and read it back, then reap the log group the fix's invocation made.
        status = _mgmt(ctx, est, "DELETE", f"/api/queues/{est['vhost_q']}/{outs['QueueName']}")[0]
        assert status == 204, f"deleting the declared queue answered {status}, not 204"
        gone = _mgmt(ctx, est, "GET", f"/api/queues/{est['vhost_q']}/{outs['QueueName']}")[0]
        assert gone == 404, f"the deleted queue still answers {gone}; the fault is not restored"
        rounds = _reap_log_groups(ctx, f"/aws/lambda/{outs['FunctionName']}", exact=True)
        assert rounds is not None, (
            f"/aws/lambda/{outs['FunctionName']} kept reappearing after every delete"
        )
        assert _log_groups(ctx, f"/aws/lambda/{outs['FunctionName']}", exact=True) == [], (
            f"/aws/lambda/{outs['FunctionName']} is still present after the reap converged"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        code, message = _error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} (got "
            f"{code!r})"
        )
        expected = f"Stack with id {est['stack']} does not exist"
        assert message == expected, (
            f"the deleted stack's refusal says {message!r}, expected {expected!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"
        # The broker's own log groups are service-created, not stack-owned; once the broker is gone
        # nothing writes to them, so one reap pass converges.
        prefix = f"/aws/amazonmq/broker/{outs['BrokerId']}/"
        assert _reap_log_groups(ctx, prefix, exact=False) is not None, (
            f"log groups under {prefix} kept reappearing after the broker was deleted"
        )
        assert _log_groups(ctx, prefix, exact=False) == [], (
            f"log groups under {prefix} survive the destroy: {_log_groups(ctx, prefix, exact=False)!r}"
        )


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Attributes a failure to the PHASES entry it happened in, since a check yields one verdict."""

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


def _error(fn) -> tuple[str, str]:
    """The error (code, message) fn() raises; a success fails the check -- for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _cloudformation_unavailable(ctx) -> bool:
    """True only when the target does not answer CloudFormation at all -- a TOOL absence."""
    from botocore.exceptions import ClientError

    try:
        ctx.client("cloudformation").list_stacks(StackStatusFilter=["CREATE_COMPLETE"])
    except ClientError:
        return False
    except Exception:  # noqa: BLE001
        return True
    return False


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        return ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0][
            "StackStatus"
        ]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise


def _deploy_estate(ctx) -> dict:
    """Apply the template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-refmq-")
    params = {
        "BrokerName": ctx.unique_name("sim2real-refmq-broker-"),
        "SecretName": ctx.unique_name("sim2real-refmq-secret-"),
        "FunctionName": ctx.unique_name("sim2real-refmq-fn-"),
        "RoleName": ctx.unique_name("sim2real-refmq-role-"),
    }
    state = {"deleted": None, "broker_id": None, "config_id": None}

    def _destroy() -> int:
        """Idempotent-once by STATE, not structure, so the net below is still a real destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_DESTROY_DEADLINE_S, interval_s=10.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _destroy_net() -> None:
        """Raises on a stack left behind, so the leak is reported (an mq broker bills hourly)."""
        if _destroy() != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    def _logs_net() -> None:
        """Service-created log groups outlive the stack: the function's, and the broker's own."""
        prefixes = [(f"/aws/lambda/{params['FunctionName']}", True)]
        if state["broker_id"]:
            prefixes.append((f"/aws/amazonmq/broker/{state['broker_id']}/", False))
        for prefix, exact in prefixes:
            if _reap_log_groups(ctx, prefix, exact=exact) is None:
                raise RuntimeError(f"log groups under {prefix} did not converge")

    def _config_net() -> None:
        """The broker's service-created configuration outlives the stack; delete it once the broker
        is gone, retrying while Amazon MQ still counts it as in use."""
        from botocore.exceptions import ClientError

        if not state["config_id"]:
            return
        mq = ctx.client("mq")
        deadline = time.monotonic() + _CONFIG_DELETE_DEADLINE_S
        while True:
            try:
                mq.delete_configuration(ConfigurationId=state["config_id"])
                return
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "NotFoundException":
                    return
                if exc.response["Error"]["Code"] != "ConflictException" or time.monotonic() > deadline:
                    raise
            time.sleep(15)

    ctx.on_cleanup(_config_net)  # pops after the stack delete and the log reap
    ctx.on_cleanup(_logs_net)  # pops after the stack delete
    ctx.on_cleanup(_destroy_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_NAMED_IAM"],
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "ROLLBACK_IN_PROGRESS", "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=15.0,
        description=f"stack {stack} reached a terminal state",
    )
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    state["broker_id"] = outs["BrokerId"]
    broker = ctx.client("mq").describe_broker(BrokerId=outs["BrokerId"])
    state["config_id"] = ((broker.get("Configurations") or {}).get("Current") or {}).get("Id")
    return {"stack": stack, "outputs": outs, "params": params, "destroy": _destroy,
            "console": None, "auth": None, "vhost_q": None}


def _resources(ctx, stack: str) -> dict:
    """Logical id -> (type, status, physical id). PAGINATED."""
    out: dict[str, tuple[str, str, str]] = {}
    for page in ctx.client("cloudformation").get_paginator("list_stack_resources").paginate(
        StackName=stack
    ):
        for r in page["StackResourceSummaries"]:
            out[r["LogicalResourceId"]] = (
                r["ResourceType"], r["ResourceStatus"], r.get("PhysicalResourceId", ""),
            )
    return out


def _mgmt(ctx, est: dict, method: str, path: str, body=None) -> tuple[int, object]:
    """One call to the broker's RabbitMQ management API: (status, decoded JSON body or None)."""
    _url, _route = ctx.endpoint_route(est["console"] + path)
    req = urllib.request.Request(
        _url, method=method,
        data=None if body is None else json.dumps(body).encode(), headers=_route,
    )
    req.add_header("Authorization", "Basic " + est["auth"])
    req.add_header("content-type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    try:
        return status, json.loads(raw) if raw else None
    except ValueError:
        return status, raw.decode(errors="replace")


def _log_groups(ctx, name: str, *, exact: bool) -> list[str]:
    found: list[str] = []
    for page in ctx.client("logs").get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix=name
    ):
        found += [g["logGroupName"] for g in page["logGroups"]
                  if not exact or g["logGroupName"] == name]
    return found


def _reap_log_groups(ctx, name: str, *, exact: bool, rounds: int = 6, interval_s: float = 5.0):
    """Delete, then poll for REAPPEARANCE over a bounded window. Returns the round it converged on,
    or None when it never did: a stream buffered by an invocation that already returned can flush
    after the delete and recreate the group."""
    from botocore.exceptions import ClientError

    logs = ctx.client("logs")
    for attempt in range(1, rounds + 1):
        for group in _log_groups(ctx, name, exact=exact):
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        deadline = time.monotonic() + 4 * interval_s
        reappeared = False
        while time.monotonic() < deadline:
            time.sleep(interval_s)
            if _log_groups(ctx, name, exact=exact):
                reappeared = True
                break
        if not reappeared:
            return attempt
    return None


def _solve(ctx, est: dict) -> tuple[dict, tuple]:
    """Run the diagnosis sequence; return (the derived diagnosis, the ops it fired)."""
    mq = ctx.client("mq")
    lam = ctx.client("lambda")
    sm = ctx.client("secretsmanager")
    logs = ctx.client("logs")
    outs = est["outputs"]
    fired: list[tuple[str, str]] = []
    answer: dict = {}

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("mq", "ListBrokers")
    matches, token = [], None
    while True:
        kw = {"MaxResults": 100, **({"NextToken": token} if token else {})}
        page = mq.list_brokers(**kw)
        matches += [b for b in page.get("BrokerSummaries", [])
                    if b["BrokerName"] == outs["BrokerName"]]
        token = page.get("NextToken")
        if not token:
            break
    assert len(matches) == 1, f"ListBrokers matched {len(matches)} brokers named {outs['BrokerName']!r}"
    op("mq", "DescribeBroker")
    broker = mq.describe_broker(BrokerId=matches[0]["BrokerId"])
    answer["broker_state"] = broker["BrokerState"]
    answer["broker_engine"] = broker["EngineType"]

    op("lambda", "ListEventSourceMappings")
    esms = []
    for page in lam.get_paginator("list_event_source_mappings").paginate(
        EventSourceArn=broker["BrokerArn"]
    ):
        esms += page["EventSourceMappings"]
    answer["esm_count"] = len(esms)
    esm = esms[0]
    answer.update(
        esm_uuid=esm["UUID"], esm_state=esm["State"], esm_result=esm.get("LastProcessingResult"),
        esm_function_arn=esm["FunctionArn"], esm_queues=esm.get("Queues"),
    )
    access = {c["Type"]: c["URI"] for c in esm.get("SourceAccessConfigurations", [])}

    op("lambda", "GetFunction")
    fn = lam.get_function(FunctionName=esm["FunctionArn"])
    answer["function_name"] = fn["Configuration"]["FunctionName"]
    op("endpoint", "GET <Code.Location>")
    _url, _route = ctx.endpoint_route(fn["Code"]["Location"])
    with urllib.request.urlopen(urllib.request.Request(_url, headers=_route), timeout=60) as resp:
        package = resp.read()
    with zipfile.ZipFile(io.BytesIO(package)) as archive:
        src = archive.read("index.js").decode()
    answer["handler_src"] = src
    answer["handler_is_stub"] = src == _HANDLER_SRC

    op("secretsmanager", "GetSecretValue")
    secret = json.loads(sm.get_secret_value(SecretId=access["BASIC_AUTH"])["SecretString"])
    answer["secret_username"] = secret["username"]
    est["auth"] = base64.b64encode(f"{secret['username']}:{secret['password']}".encode()).decode()
    est["console"] = broker["BrokerInstances"][0]["ConsoleURL"].rstrip("/")
    answer["vhost"] = access["VIRTUAL_HOST"]
    est["vhost_q"] = urllib.parse.quote(answer["vhost"], safe="")
    queue = answer["esm_queues"][0]

    op("endpoint", "GET /api/queues/<vhost>")
    status, listing = _mgmt(ctx, est, "GET", f"/api/queues/{est['vhost_q']}")
    answer["queues_status"] = status
    answer["queue_names"] = sorted(q["name"] for q in listing) if isinstance(listing, list) else listing
    op("endpoint", "GET /api/queues/<vhost>/<queue>")
    answer["queue_status"] = _mgmt(ctx, est, "GET", f"/api/queues/{est['vhost_q']}/{queue}")[0]
    op("endpoint", "GET /api/connections")
    answer["connections"] = _mgmt(ctx, est, "GET", "/api/connections")[1]

    op("logs", "DescribeLogGroups")
    group = f"/aws/lambda/{answer['function_name']}"
    answer["invoked_before_fix"] = bool(_log_groups(ctx, group, exact=True))

    op("endpoint", "PUT /api/queues/<vhost>/<queue>")
    answer["declare_status"] = _mgmt(
        ctx, est, "PUT", f"/api/queues/{est['vhost_q']}/{queue}", {"durable": True}
    )[0]
    marker = ctx.unique_name("sim2real-refmq-msg-")
    answer["marker"] = marker
    op("endpoint", "POST /api/exchanges/<vhost>/amq.default/publish")
    answer["publish"] = _mgmt(
        ctx, est, "POST", f"/api/exchanges/{est['vhost_q']}/amq.default/publish",
        {"properties": {}, "routing_key": queue, "payload": marker, "payload_encoding": "string"},
    )[1]

    op("logs", "FilterLogEvents")

    def _delivered() -> list[str]:
        from botocore.exceptions import ClientError

        try:
            events = logs.filter_log_events(
                logGroupName=group, filterPattern=f'"{marker}"'
            )["events"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return []
            raise
        return [e["message"] for e in events]

    # Exit on ANY line naming the marker, then assert its exact shape in run(): gating on the
    # expected text would make that assertion unable to fail.
    answer["delivered"] = _poll(_delivered, bool, timeout_s=_DELIVERY_DEADLINE_S, interval_s=15.0,
                                description=f"a consumer log line naming {marker}")
    op("lambda", "GetEventSourceMapping")
    answer["esm_state_after"] = lam.get_event_source_mapping(UUID=esm["UUID"])["State"]
    return answer, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

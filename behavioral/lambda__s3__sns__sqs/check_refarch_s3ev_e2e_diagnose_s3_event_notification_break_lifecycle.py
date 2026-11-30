"""refarch-s3ev-e2e-diagnose-s3-event-notification-break-lifecycle."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import time
import zipfile
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-s3ev-e2e-diagnose-s3-event-notification-break-lifecycle"

#: Both `e2e` and `lifecycle`, which is how the scenario gate tells this shape from the shipped
#: checks whose GROUP merely contains `lifecycle`; the leading `deploy` token is what makes the
#: gate require the `deployments/` sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. `cloudformation`, `iam` and `logs` are exercised too, but as
#: infrastructure OF the replay — the deploy front end, the handler's execution role, and the group
#: the handler's own evidence lands in.
SERVICES = ["lambda", "s3", "sns", "sqs"]

#: The four phases this task HAS. `setup` is omitted because nothing seeds state this
#: task consumes; `pre_invoke` and `post_invoke` are omitted
#: because the task ships neither hook. Recorded in the report's lifecycle.phases_omitted.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cfn-s3-eventnotif" / "template.json"

#: Notification arming is an unbounded upper tail rather than a budget — MEASURED in this account
#: at round 1 (about 10 s) on one run and round 27 (about 290 s) on the next, against the 300-330 s
#: reported elsewhere in this scenario — so the positive control polls to the condition and never
#: asserts the typical case. Declared above 300 s, which also lifts this suite's wrapper to 1800 s.
_ARM_DEADLINE_S = 600.0

#: The absence window for "no event was delivered", opened only after the queue is proven reachable.
_ABSENCE_WINDOW_S = 45.0


@tags("axis:negative-delivery", "concern:e2e", "concern:deploy", "plane:data", "dp:api")
def run(ctx) -> None:
    """Both custom resources report CREATE_COMPLETE while installing zero S3 notification targets:
    the handler's merge drops the input configuration when the bucket starts unconfigured, so no
    event delivers until the same configuration is installed directly.
    """
    trajectory = _Trajectory
    handler_src = _NOTIFICATION_MANAGER_JS

    # Token every GLOBALLY-scoped name and only those: the function and its role are account-global,
    # while the bucket, queue and topic names are CloudFormation-generated off the tokenised stack
    # name, so they inherit it.
    tok = ctx.unique_name("sim2real-refarch-s3ev-e2e-")
    fn_name, role_name = f"{tok}-mgr", f"{tok}-role"
    log_group = f"/aws/lambda/{fn_name}"

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        ctx.on_cleanup(lambda: _empty(ctx, est["bucket"]))  # net for phase 3
        assert est["bucket"] and est["queue_url"] and est["topic"], (
            f"the stack produced incomplete outputs: {est!r}"
        )
        # The task's answer's second half — "permissions are correct and never come into play" —
        # is only meaningful if the permissions really are there. Assert them as DEPLOYED state.
        qpol = json.loads(ctx.client("sqs").get_queue_attributes(
            QueueUrl=est["queue_url"], AttributeNames=["Policy"])["Attributes"]["Policy"])
        assert _grants(qpol, "sqs:SendMessage", est["bucket_arn"]) is True, (
            f"the deployed queue policy does not allow s3.amazonaws.com sqs:SendMessage scoped to "
            f"{est['bucket_arn']!r}: {qpol!r}"
        )
        tpol = json.loads(ctx.client("sns").get_topic_attributes(
            TopicArn=est["topic"])["Attributes"]["Policy"])
        assert _grants(tpol, "sns:Publish", est["bucket_arn"]) is True, (
            f"the deployed topic policy does not allow s3.amazonaws.com sns:Publish scoped to "
            f"{est['bucket_arn']!r}: {tpol!r}"
        )

    with j.phase("solve"):
        mgr = _Manager(ctx, fn_name, role_name)
        ctx.on_cleanup(lambda: _reap_log_group(ctx, log_group))  # net for phase 3
        ctx.on_cleanup(mgr.teardown)  # net for phase 3, BEFORE anything is created
        outcome = _solve(ctx, est, mgr, trajectory, handler_src)

        # The fixed sequence is GRADED, not passed around: this is the claim that these
        # operations, in this order, are sufficient to reach the diagnosis.
        assert outcome["fired"] == trajectory.OPS, (
            f"the replay fired {outcome['fired']!r}, but the fixed sequence is "
            f"{trajectory.OPS!r}"
        )

        # 1. Both custom resources "succeed": the handler returns a PhysicalResourceId, which is
        #    exactly what makes CloudFormation mark them CREATE_COMPLETE.
        assert outcome["physical_ids"] == ["SampleBucketNotificationA",
                                           "SampleBucketNotificationB"], (
            f"the handler returned PhysicalResourceIds {outcome['physical_ids']!r}; both "
            f"invocations must return normally, because a handler that FAILED would have surfaced "
            f"as a stack failure and there would be no mystery to diagnose"
        )
        assert outcome["function_errors"] == [], (
            f"the handler raised on {outcome['function_errors']!r} — the reported break is a "
            f"handler that succeeds, so a raising handler is a different defect"
        )

        # 2. The bucket nevertheless carries ZERO notification configurations. THE derivation.
        assert outcome["installed"] == {}, (
            f"after both custom resources reported success the bucket holds "
            f"{outcome['installed']!r}; the break is that it holds NOTHING — the merge "
            f"iterates the current configuration's keys, and a bucket with no prior configuration "
            f"has none"
        )

        # 3. The handler's own evidence, which is what the task's answer cites: it logged the
        #    configuration it was about to put, and that configuration was empty.
        assert len(outcome["logged_documents"]) == 2, (
            f"the handler's log group {log_group!r} reports "
            f"{len(outcome['logged_documents'])} configuration document(s), expected one per "
            f"invocation. The put itself is invisible from the outside, so this line is the only "
            f"evidence of what the merge produced. The lines seen were {outcome['log_sample']!r}"
        )
        assert outcome["logged_target_keys"] == [], (
            f"the handler logged configurations carrying the destination families "
            f"{outcome['logged_target_keys']!r}: {outcome['logged_documents']!r}. The merge must "
            f"drop the input entirely — it copies only keys already present in the CURRENT "
            f"configuration, and an unconfigured bucket has none — so a document naming a queue or "
            f"topic would mean the handler DID try to install something and the break is elsewhere"
        )

        # 4. The consequence, and the differential barrier that makes the absence mean something:
        #    an upload under CategoryA/ delivers nothing while unwired, and the SAME upload pattern
        #    delivers once the configuration is installed directly.
        assert outcome["unwired_deliveries"] == [], (
            f"the queue received {outcome['unwired_deliveries']!r} from a bucket with no "
            f"notification configuration — without a configuration S3 never attempts delivery, so "
            f"nothing may arrive, not even the s3:TestEvent probe"
        )
        assert outcome["wired_deliveries"], (
            f"the control failed: after installing the CategoryA/ configuration directly, an upload "
            f"still delivered nothing (uploaded {outcome['wired_uploads']!r}). Without this the "
            f"absence above would pass against an emulator that never delivers anything"
        )
        assert outcome["wired_test_events"], (
            f"installing the configuration directly delivered no s3:TestEvent probe (the queue "
            f"received {outcome['wired_deliveries']!r}). The probe is how S3 validates a destination "
            f"as it accepts a configuration, so its presence here and its absence above are the same "
            f"claim from both sides: no configuration means not even a probe"
        )
        assert set(outcome["wired_deliveries"]) <= set(outcome["wired_uploads"]), (
            f"the queue received {sorted(set(outcome['wired_deliveries']) - set(outcome['wired_uploads']))!r}, "
            f"which no upload in this replay produced"
        )
        print(f"  [replay] armed on round {outcome['rounds']}", flush=True)

    with j.phase("cleanup"):
        # LOAD-BEARING, not cosmetic: this is what CDK's autoDeleteObjects would have done, and the
        # carved bucket is plain DeletionPolicy=Delete, so phase 4 DELETE_FAILEDs on a non-empty one.
        assert _empty(ctx, est["bucket"]) == 0, "cleanup left objects in the bucket"
        assert mgr.teardown() is True, "cleanup did not tear down the handler and its role"
        got = _poll(
            lambda: _absent_error(lambda: ctx.client("lambda").get_function(FunctionName=fn_name)),
            lambda c: c[0] == "ResourceNotFoundException",
            timeout_s=60.0, interval_s=3.0, description=f"function {fn_name} gone")
        fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
        assert got == ("ResourceNotFoundException", f"Function not found: {fn_arn}"), (
            f"{fn_name} still resolves after cleanup (got {got!r})"
        )
        # `delete_function` does NOT delete /aws/lambda/<fn>, and a log stream flushed after the
        # delete recreates the group, so one delete is a round rather than a teardown.
        assert _reap_log_group(ctx, log_group) is True, (
            f"the log group {log_group!r} kept reappearing after delete_log_group"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee, not the data services'. S3 puts no bound
        # on when a deleted bucket stops answering, so bucket absence is not promptly assertable and
        # asserting it makes a correct teardown read as a fidelity failure. Pass the stack NAME:
        # with the StackId ARN this call SUCCEEDS after DELETE_COMPLETE and returns every resource
        # as DELETE_COMPLETE.
        got = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {got!r}) — the delete did not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== the replay =============================================================================
def _solve(ctx, est: dict, mgr: _Manager, traj, handler_src: str) -> dict:
    """Replay the two custom resources and observe the break. Returns what `run` grades.

    Nothing is asserted in here: a helper-side assert cannot fail the check, so every claim is
    returned and graded in `run`.
    """
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    mgr.create(op, est["bucket_arn"], handler_src, traj.CREATE_FUNCTION_RETRY_S)

    props_a, props_b = traj.resource_properties(est["bucket"], est["queue_arn"], est["topic"])
    physical_ids: list[str] = []
    function_errors: list[str] = []
    for logical_id, props in (("SampleBucketNotificationA", props_a),
                              ("SampleBucketNotificationB", props_b)):
        op("lambda", "Invoke")
        resp = lam.invoke(
            FunctionName=mgr.fn,
            Payload=json.dumps(traj.custom_resource_event(logical_id, props)).encode())
        payload = resp["Payload"].read().decode()
        # An invocation that RAISED still returns HTTP 200 with a FunctionError; reading it is what
        # turns "nothing was installed" into the handler traceback that would explain why.
        if resp.get("FunctionError"):
            function_errors.append(f"{logical_id}: {resp['FunctionError']} {payload[:300]}")
            continue
        physical_ids.append((json.loads(payload) or {}).get("PhysicalResourceId", ""))

    op("s3", "GetBucketNotificationConfiguration")
    installed = {k: v for k, v
                 in s3.get_bucket_notification_configuration(Bucket=est["bucket"]).items()
                 if k != "ResponseMetadata"}

    op("logs", "FilterLogEvents")
    evidence = _handler_evidence(ctx, f"/aws/lambda/{mgr.fn}")

    # The unwired upload: no configuration, so no delivery may occur at all.
    op("s3", "PutObject")
    s3.put_object(Bucket=est["bucket"], Key="CategoryA/test.csv", Body=b"id,name\n1,alpha\n")
    op("sqs", "ReceiveMessage")
    unwired = _delivered_keys(ctx, est["queue_url"], seconds=_ABSENCE_WINDOW_S)

    # The control: install the CategoryA/ configuration the handler should have installed, then
    # prove the same upload pattern DOES arrive. Same observable as the absence above, which is what
    # makes the absence a finding rather than an unexercised path.
    op("s3", "PutBucketNotificationConfiguration")
    _install(ctx, est["bucket"], {"QueueConfigurations": [
        dict(props_a["NotificationConfiguration"]["QueueConfigurations"][0])]})
    end = time.monotonic() + _ARM_DEADLINE_S
    uploads: list[str] = []
    delivered: list[str] = []
    probes: list[str] = []
    rounds = 0
    while time.monotonic() < end and not delivered:
        rounds += 1
        key = f"CategoryA/fresh{rounds}.csv"
        s3.put_object(Bucket=est["bucket"], Key=key, Body=b"id,name\n2,beta\n")
        uploads.append(key)
        # A NEW key every round: an event that fires before the configuration arms is dropped and
        # never redelivered. The s3:TestEvent probe is split out rather than filtered away — its
        # ABSENCE is what the unwired half asserts, so its PRESENCE here is the mirror claim.
        for seen in _delivered_keys(ctx, est["queue_url"], seconds=10.0):
            (probes if seen == "s3:TestEvent" else delivered).append(seen)

    return {
        "fired": tuple(fired),
        "physical_ids": physical_ids,
        "function_errors": function_errors,
        "installed": installed,
        "logged_documents": evidence["documents"],
        "logged_target_keys": evidence["target_keys"],
        "log_sample": evidence["sample"],
        "unwired_deliveries": unwired,
        "wired_uploads": uploads,
        "wired_deliveries": delivered,
        "wired_test_events": probes,
        "rounds": rounds,
    }


class _Manager:
    """The NotificationManager handler and its role, with ONE idempotent-once teardown.

    `teardown()` is graded on the happy path in `cleanup` and also registered directly as the
    `on_cleanup` net; idempotency by STATE makes the second call a no-op, not a double delete.
    """

    def __init__(self, ctx, fn_name: str, role_name: str) -> None:
        self.ctx, self.fn, self.role = ctx, fn_name, role_name
        self._torn = False

    def create(self, op, bucket_arn: str, source: str, retry_s: float) -> None:
        iam = self.ctx.client("iam")
        lam = self.ctx.client("lambda")
        op("iam", "CreateRole")
        role_arn = iam.create_role(
            RoleName=self.role,
            AssumeRolePolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow",
                               "Principal": {"Service": "lambda.amazonaws.com"},
                               "Action": "sts:AssumeRole"}]}),
            Description="replay of the NotificationManager execution role",
            Tags=[{"Key": "sim2real:managed", "Value": "true"}],
        )["Role"]["Arn"]
        op("iam", "PutRolePolicy")
        iam.put_role_policy(
            RoleName=self.role, PolicyName="notification-manager",
            PolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow",
                     "Action": ["s3:GetBucketNotification", "s3:PutBucketNotification"],
                     "Resource": bucket_arn},
                    {"Effect": "Allow",
                     "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                     "Resource": "*"},
                ]}),
        )
        op("lambda", "CreateFunction")
        _poll(lambda: _create_function(lam, self.fn, role_arn, source), bool,
              timeout_s=retry_s, interval_s=5.0,
              description=f"function {self.fn} created (role {self.role} assumable by Lambda)")
        # MEASURED, and a fifth wait a carve never inherits from CloudFormation: `create_function`
        # returns while the function is still `Pending`, and the first `invoke` then fails
        # ResourceConflictException "The function is currently in the following state: Pending".
        # CFN hides this inside its resource handler. Poll the state rather than sleeping.
        _poll(lambda: lam.get_function_configuration(FunctionName=self.fn).get("State"),
              lambda s: s == "Active", timeout_s=180.0, interval_s=3.0,
              description=f"function {self.fn} reached State=Active and is invocable")

    def teardown(self) -> bool:
        """Idempotent-once by STATE, so the net stays a real destroy rather than a structural no-op."""
        if self._torn:
            return True
        lam = self.ctx.client("lambda")
        iam = self.ctx.client("iam")
        _swallow(lambda: lam.delete_function(FunctionName=self.fn),
                 absent=("ResourceNotFoundException",))
        _swallow(lambda: iam.delete_role_policy(
            RoleName=self.role, PolicyName="notification-manager"), absent=("NoSuchEntity",))
        _swallow(lambda: iam.delete_role(RoleName=self.role), absent=("NoSuchEntity",))
        self._torn = True
        return True


def _create_function(lam, name: str, role_arn: str, source: str) -> str:
    """The function's ARN, or "" while the freshly created role is not yet assumable by Lambda.

    The source is a string and the zip is built in memory, so there is no CDK asset: a synthesised
    function references Code.S3Bucket/S3Key in a bootstrap bucket that does not exist in a leased
    account, and that reference fails with a NoSuchKey which reads exactly like a fidelity gap.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.js", source)
    try:
        return lam.create_function(
            FunctionName=name, Runtime="nodejs22.x", Role=role_arn, Handler="index.handler",
            Timeout=60, Code={"ZipFile": buf.getvalue()},
            Tags={"sim2real:managed": "true"})["FunctionArn"]
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ResourceConflictException":  # a retry that in fact landed
            return lam.get_function(FunctionName=name)["Configuration"]["FunctionArn"]
        if code == "InvalidParameterValueException" and "assumed by Lambda" in str(exc):
            return ""
        raise


def _handler_evidence(ctx, log_group: str, *, deadline_s: float = 240.0) -> dict:
    """The configuration documents the handler LOGGED, and whether any carries a notification target.

    The handler prints the document it is about to put. That line is the only externally visible
    evidence of the merge's outcome, and the task's answer cites it directly.

    Two measured corrections to how this must be read:

    * It must NOT use a `filterPattern`. `filter_log_events(filterPattern="newConfiguration")`
      returned zero events against a group that demonstrably held the line, because the handler's
      text is `newConfiguration: '...'` and CloudWatch Logs' text matching does not treat the bare
      word as a substring of that token. Pull every event and scan in Python; the group holds only
      this replay's invocations.
    * The task's answer says the merge leaves `mergedConfig` as `{}`. It does not, and the
      difference matters for what may be asserted: the JS SDK v3 response object carries a
      `$metadata` key, so `Object.entries(currentConfiguration)` DOES iterate once and the merged
      document comes out as `{"$metadata": ...}`. The effect is the same — S3 installs no target from
      it — but a check asserting the literal `{}` fails against the real handler. So the assertion is
      the one that is actually true and actually load-bearing: the merged document carries NO
      notification configuration key, i.e. the input was dropped entirely.
    """
    import re as _re

    logs = ctx.client("logs")
    end = time.monotonic() + deadline_s
    sample: list[str] = []
    while time.monotonic() < end:
        events: list[dict] = []
        try:
            for page in logs.get_paginator("filter_log_events").paginate(logGroupName=log_group):
                events.extend(page.get("events") or [])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            events = []
        sample = [e["message"].strip() for e in events]
        documents = [m for msg in sample
                     for m in _re.findall(r"newConfiguration:\s*'(.*?)'[,\s}\n]", msg)]
        if documents:
            keys = sorted({k for doc in documents for k in _configuration_keys(doc)})
            return {"documents": documents, "target_keys": keys,
                    "sample": [s[:400] for s in sample]}
        time.sleep(5.0)
    return {"documents": [], "target_keys": [], "sample": [s[:400] for s in sample]}


def _configuration_keys(document: str) -> list[str]:
    """The notification-target keys a logged configuration document carries.

    `$metadata` is deliberately NOT one of them: it is the JS SDK's own response marker, not a
    destination family, and it is the single key the buggy merge does copy across.
    """
    try:
        parsed = json.loads(document)
    except ValueError:
        return ["<unparseable>"]
    return sorted(k for k in parsed
                  if k in ("QueueConfigurations", "TopicConfigurations",
                           "LambdaFunctionConfigurations", "EventBridgeConfiguration"))


def _delivered_keys(ctx, url: str, *, seconds: float) -> list[str]:
    """Object keys delivered to the queue within *seconds*, s3:TestEvent probes included as markers.

    The TestEvent matters here: S3 sends one when a configuration is installed, and it carries no
    `Records`. Under the break no configuration is ever installed, so not even the probe may arrive
    — which is why it is reported rather than filtered away.
    """
    sqs = ctx.client("sqs")
    keys: list[str] = []
    end = time.monotonic() + seconds
    while True:
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in resp.get("Messages") or []:
            body = json.loads(msg["Body"])
            if body.get("Event") == "s3:TestEvent":
                keys.append("s3:TestEvent")
            keys.extend(r["s3"]["object"]["key"] for r in body.get("Records") or [])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if time.monotonic() >= end:
            return keys


def _install(ctx, bucket: str, config: dict, *, deadline_s: float = 90.0) -> None:
    """Put the configuration, retrying S3's eventually-consistent destination-policy read."""
    s3 = ctx.client("s3")
    end = time.monotonic() + deadline_s
    while True:
        try:
            s3.put_bucket_notification_configuration(
                Bucket=bucket, NotificationConfiguration=config)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgument" or time.monotonic() >= end:
                raise
            time.sleep(3.0)


def _grants(policy: dict, action: str, bucket_arn: str) -> bool:
    """Whether *policy* lets s3.amazonaws.com perform *action* scoped to *bucket_arn*."""
    for stmt in policy.get("Statement") or []:
        principal = stmt.get("Principal") or {}
        actions = stmt.get("Action")
        actions = [actions] if isinstance(actions, str) else (actions or [])
        conditions = json.dumps(stmt.get("Condition") or {})
        if (stmt.get("Effect") == "Allow"
                and principal.get("Service") == "s3.amazonaws.com"
                and action in actions
                and bucket_arn in conditions):
            return True
    return False


# ===== the fixed operation sequence ===========================================================
class _Trajectory:
    """The fixed sequence of operations that reaches the S3 event notification diagnosis.

    Recorded once, verified against real AWS, then fixed in place. A live model synthesising calls at
    run time cannot be an oracle, so the sequence is data and the check compares what it fired against
    `OPS`. The claim `OPS` carries is that these operations, in this order, are SUFFICIENT to reach
    the diagnosis and that nothing outside them was needed.

    Recorded as SDK operations rather than CLI argv: argv would pin the toolchain, since the same
    `aws s3api put-bucket-notification-configuration` emits different bytes across CLI versions and
    the expected outcome then moves.
    """

    #: First occurrence, in order. `logs` and `iam` are infrastructure OF the replay rather than
    #: subjects of it, which is why they appear here but not in the check's SERVICES.
    OPS = (
        ("iam", "CreateRole"),
        ("iam", "PutRolePolicy"),
        ("lambda", "CreateFunction"),
        ("lambda", "Invoke"),
        ("s3", "GetBucketNotificationConfiguration"),
        ("logs", "FilterLogEvents"),
        ("s3", "PutObject"),
        ("sqs", "ReceiveMessage"),
        ("s3", "PutBucketNotificationConfiguration"),
    )

    #: A freshly created role is not immediately assumable by Lambda, and `create_function` then
    #: fails InvalidParameterValueException "The role defined for the function cannot be assumed by
    #: Lambda". CloudFormation hides this wait inside its resource handler; a carve inherits none.
    CREATE_FUNCTION_RETRY_S = 120.0

    #: What the stack's custom resources pass to the handler. Two invocations against ONE bucket,
    #: which is the whole shape of the reported break: SampleBucketNotificationA installs the
    #: CategoryA/ queue target, SampleBucketNotificationB installs the CategoryB/ topic target, and
    #: both run against the same initially-empty current configuration.
    @staticmethod
    def resource_properties(bucket: str, queue_arn: str, topic_arn: str) -> tuple[dict, dict]:
        """The `ResourceProperties` of SampleBucketNotificationA and SampleBucketNotificationB."""
        return (
            {
                "BucketName": bucket,
                "NotificationConfiguration": {
                    "QueueConfigurations": [{
                        "Id": "SampleQueueNotification",
                        "Events": ["s3:ObjectCreated:*"],
                        "Filter": {"Key": {"FilterRules": [
                            {"Name": "prefix", "Value": "CategoryA/"},
                        ]}},
                        "QueueArn": queue_arn,
                    }],
                },
            },
            {
                "BucketName": bucket,
                "NotificationConfiguration": {
                    "TopicConfigurations": [{
                        "Id": "SampleSnsNotification",
                        "Events": ["s3:ObjectCreated:*"],
                        "Filter": {"Key": {"FilterRules": [
                            {"Name": "prefix", "Value": "CategoryB/"},
                        ]}},
                        "TopicArn": topic_arn,
                    }],
                },
            },
        )

    @staticmethod
    def custom_resource_event(logical_id: str, properties: dict) -> dict:
        """A Create event shaped as `cr.Provider`'s onEventHandler receives one.

        The provider owns the CloudFormation response protocol; the handler under test is the
        onEventHandler, so invoking it directly with this payload is what the provider would do. A
        handler that returns a PhysicalResourceId is what makes CloudFormation report CREATE_COMPLETE.
        """
        return {
            "RequestType": "Create",
            "RequestId": "00000000-0000-0000-0000-000000000000",
            # A fabricated, never-dereferenced StackId: the handler only logs it, so its region and
            # account are placeholders rather than an environment assumption.
            "StackId": "arn:aws:cloudformation:us-east-1:000000000000:stack/replay/0",
            "LogicalResourceId": logical_id,
            "ResourceType": "Custom::AWS",
            "ResourceProperties": properties,
        }


#: The NotificationManager onEventHandler, merge bug included. It is zipped in
#: memory as `index.js` and deployed by `_Manager.create`; the replay runs this exact source.
_NOTIFICATION_MANAGER_JS = r'''const { S3Client, GetBucketNotificationConfigurationCommand, PutBucketNotificationConfigurationCommand } = require("@aws-sdk/client-s3");
const s3Client = new S3Client({ region: process.env.AWS_REGION });

exports.handler = async function (event, context) {
    console.log(event.RequestId, event.StackId, event.LogicalResourceId, JSON.stringify(event, undefined, 2));
    try {
        const props = event.ResourceProperties;
        const getParams = {
            Bucket: props.BucketName
        };
        const getBucketNotConfig = new GetBucketNotificationConfigurationCommand(getParams);
        const currentConfiguration = await s3Client.send(getBucketNotConfig);
        const mergedConfiguration = mergeConfigurations(event.RequestType, props.NotificationConfiguration, currentConfiguration);
        const putParams = {
            Bucket: props.BucketName,
            NotificationConfiguration: mergedConfiguration
        };
        console.log(event.RequestId, event.StackId, event.LogicalResourceId, {
            bucket: props.BucketName,
            previousConfiguration: JSON.stringify(currentConfiguration),
            newConfiguration: JSON.stringify(mergedConfiguration)
        });
        const putBucketNotificationCommand = new PutBucketNotificationConfigurationCommand(putParams);
        await s3Client.send(putBucketNotificationCommand);
        return { PhysicalResourceId: event.PhysicalResourceId || event.LogicalResourceId };
    } catch (e) {
        console.error(event.RequestId, event.StackId, event.LogicalResourceId, e);
        throw new Error(e.message + "\nMore information in CloudWatch Log Stream: " + context.logStreamName);
    }

    function mergeConfigurations(request, inputConfig, currentConfig) {
        const mergedConfig = {};
        for (const [key, value] of Object.entries(currentConfig)) {
            mergedConfig[key] = value;
            const input = inputConfig[key];
            if (input && input.length) {
                const inputIds = new Set(input.map(function(obj) { return obj.Id; }));
                if (request === "Delete") {
                    mergedConfig[key] = value.filter(function(obj) { return !inputIds.has(obj.Id); });
                } else {
                    const filterConfig = value.filter(function(obj) { return !inputIds.has(obj.Id); });
                    mergedConfig[key] = filterConfig.concat(input);
                }
            }
        }
        return mergedConfig;
    }
};
'''


# ===== plumbing ===============================================================================
class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, not a wrapper frame: the runner keeps only the last few
    formatted traceback entries. An AssertionError stays an AssertionError (those are graded
    MISMATCH and everything else ERROR), and a non-assertion's original text is interpolated.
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


def _poll(probe, predicate, *, timeout_s=180.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises, or ("<succeeded>", "") when it SUCCEEDS — for POLLING an
    absence."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    return "<succeeded>", ""


def _swallow(fn, *, absent: tuple[str, ...]) -> None:
    """Run a teardown step; only the resource's own absent code is quiet, everything else raises."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in absent:
            raise


def _log_group_present(ctx, name: str) -> bool:
    groups = ctx.client("logs").describe_log_groups(
        logGroupNamePrefix=name).get("logGroups") or []
    return any(g.get("logGroupName") == name for g in groups)


def _reap_log_group(ctx, name: str, *, rounds: int = 4, window_s: float = 20.0) -> bool:
    """Delete a Lambda log group until it stays gone. True once a window passes with no reappearance.

    `delete_function` does not remove `/aws/lambda/<fn>`, and a log stream buffered by an invocation
    that already returned can flush AFTER the delete and recreate the group. Bounded, so a target
    that recreates it forever reports a leak instead of hanging.
    """
    for _ in range(rounds):
        _swallow(lambda: ctx.client("logs").delete_log_group(logGroupName=name),
                 absent=("ResourceNotFoundException",))
        deadline, back = time.monotonic() + window_s, False
        while time.monotonic() < deadline:
            if _log_group_present(ctx, name):
                back = True
                break
            time.sleep(4.0)
        if not back:
            return True
    raise AssertionError(f"log group {name} kept reappearing after {rounds} deletes")


def _empty(ctx, bucket: str) -> int:
    """Delete every object version and delete marker. Returns what remains, or raises.

    NoSuchBucket is not a failure: this runs graded in phase 3 and again from the net after phase 4
    destroyed the stack, by which point there is no bucket left and nothing has leaked.
    """
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        return len(_list_keys(ctx, bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


def _list_keys(ctx, bucket: str, *, prefix: str = "") -> list[str]:
    """Paginated: the account is shared, so page one is not the answer."""
    keys: list[str] = []
    pages = ctx.client("s3").get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix)
    for page in pages:
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-refarch-s3ev-e2e-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net below still resolves as a real destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=420.0, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        if _delete() != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: killed mid-apply, the stack would strand
    cfn.create_stack(StackName=stack, TemplateBody=TEMPLATE.read_text(),
                     Tags=[{"Key": "sim2real:managed", "Value": "true"}])
    # Poll for ANY terminal state, then assert success: waiting only for CREATE_COMPLETE means a
    # rollback spins for the whole budget and reports a timeout instead of the status explaining it.
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=420.0, interval_s=5.0, description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "bucket": outs.get("BucketName", ""),
            "bucket_arn": outs.get("BucketArn", ""), "queue_url": outs.get("QueueUrl", ""),
            "queue_arn": outs.get("QueueArn", ""), "topic": outs.get("TopicArn", ""),
            "destroy": _delete}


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

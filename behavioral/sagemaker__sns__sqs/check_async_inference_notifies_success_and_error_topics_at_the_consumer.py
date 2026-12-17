"""async-inference-notifies-success-and-error-topics-at-the-consumer."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "async-inference-notifies-success-and-error-topics-at-the-consumer"
GROUP = "eventing"
SERVICES = ["sagemaker", "sns", "sqs"]


# The local docker daemon pulls the base image (python:3.11-slim from Docker Hub) itself; every
# ECR, SageMaker, SNS and SQS call goes to the target.
@tags("axis:negative-delivery", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "concern:eventing", "dp:api", "dp:native", "plane:data")
def run(ctx) -> None:
    """An async inference success publishes exactly one SuccessTopic message (InferenceId, OutputLocation
    and the container's response bytes) seen at the SQS consumer while ErrorTopic stays empty; a failed
    invocation is the exact mirror, and neither topic receives the other's event.
    """
    require_tools("docker", "aws")

    success_topic, success_queue = _topic_with_queue(ctx, "success")
    error_topic, error_queue = _topic_with_queue(ctx, "error")
    bucket = _create_bucket(ctx)
    image_uri = _build_and_push_echo_image(ctx)
    role_arn = _create_execution_role(ctx, bucket, [success_topic, error_topic])
    endpoint_name = _deploy_async_endpoint(
        ctx, image_uri, role_arn, bucket, success_topic, error_topic
    )

    # On real AWS, configuring NotificationConfig makes
    # SageMaker publish a ONE-TIME `{"eventSource":"aws:sagemaker","eventName":"TestNotification"}`
    # to EACH of SuccessTopic and ErrorTopic -- independent of any invocation, to prove sns:Publish
    # reachability before the endpoint is used. Undrained, it is mistaken for the real per-
    # invocation notification below and the genuine InferenceResult event then reads as an illegal
    # extra message. This is the real contract; drain it before the per-invocation counts mean
    # anything.
    _drain_test_notification(ctx, success_queue, "SuccessTopic")
    _drain_test_notification(ctx, error_queue, "ErrorTopic")

    s3 = ctx.client("s3")
    smr = ctx.client("sagemaker-runtime")

    # ---- Leg 1: a successful inference. The payload is run-unique so the notification body cannot
    # be satisfied by a recording, and small enough that the documented 128 KB inclusion gate
    # cannot be the reason it is absent.
    payload = f"async-notify-{ctx.unique_name('payload-')}".encode()
    input_key = "async-input/present.bin"
    s3.put_object(Bucket=bucket, Key=input_key, Body=payload)
    success_id = ctx.unique_name("inf-ok-")
    ok = smr.invoke_endpoint_async(
        EndpointName=endpoint_name,
        InputLocation=f"s3://{bucket}/{input_key}",
        ContentType="application/octet-stream",
        InferenceId=success_id,
    )
    output_location = ok["OutputLocation"]
    started = time.monotonic()

    # The terminal read is at the CONSUMER (SQS ReceiveMessage), through a different
    # service and a different operation than the producer's InvokeEndpointAsync.
    ok_body = _receive_exactly_one(ctx, success_queue, _NOTIFY_TIMEOUT_S, "SuccessTopic")
    latency_s = time.monotonic() - started

    assert success_id in ok_body, (
        f"the success notification must carry the InferenceId this run minted: {success_id!r} not "
        f"present in the delivered message (first 300 chars: {ok_body[:300]!r})"
    )
    assert output_location in ok_body, (
        f"the success notification must carry the OutputLocation InvokeEndpointAsync returned: "
        f"{output_location!r} not present in the delivered message (first 300 chars: "
        f"{ok_body[:300]!r})"
    )
    # On real AWS the response bytes are not inline text -- they are
    # BASE64-encoded inside a nested `responseBody.content` member. The container echoes its
    # input, so the decoded bytes must equal `payload` exactly, and a target that wires the topic
    # but omits the response, or that inlines it unencoded, fails here.
    response_bytes = _response_body_bytes(ok_body)
    assert response_bytes == payload, (
        f"IncludeInferenceResponseIn=['SUCCESS_NOTIFICATION_TOPIC'] must put the container's exact "
        f"response bytes, BASE64-decoded, in responseBody.content: expected {payload!r}, got "
        f"{response_bytes!r}"
    )
    assert _invocation_status(ok_body) == "Completed", (
        f"the success notification's invocationStatus must be 'Completed', got "
        f"{_invocation_status(ok_body)!r} (first 300 chars: {ok_body[:300]!r})"
    )

    # ---- The delivery negative, on the SAME wiring, bounded by the latency just MEASURED rather
    # than by a bare sleep, with a second independent observable.
    hold_s = max(3.0 * latency_s, _MIN_HOLD_S)
    # A window shorter than 3x the measured latency scores a CORRECT-but-slower target as having
    # blocked, so this refuses to run a shortened window rather than
    # quietly weakening the negative. If the replay trips this, the fix is a raised suite budget
    # (verify_slow's 2700 s), never a smaller multiple.
    if hold_s > _MAX_HOLD_S:
        raise AssertionError(
            f"the success notification took {latency_s:.0f}s, so B5's >=3L absence window is "
            f"{hold_s:.0f}s, which does not fit this check's {_MAX_HOLD_S:.0f}s allowance inside "
            f"the 1800 s suite ceiling. This is a BUDGET failure, not a fidelity one: re-home the "
            f"check under a raised budget rather than shortening the window."
        )
    _assert_queue_stays_empty(
        ctx, error_queue, hold_s,
        f"ErrorTopic must receive nothing for a successful inference (held {hold_s:.0f}s = 3x the "
        f"{latency_s:.0f}s success latency measured on the same wiring in this run)",
    )

    # ---- Leg 2: the mirror image. The input object was never created, so the async worker cannot
    # fetch it. This leg is also the positive control proving the ERROR wiring works at all -- and
    # therefore that the hold above measured an absence, not a dead path.
    error_id = ctx.unique_name("inf-bad-")
    bad = smr.invoke_endpoint_async(
        EndpointName=endpoint_name,
        InputLocation=f"s3://{bucket}/async-input/never-created.bin",
        ContentType="application/octet-stream",
        InferenceId=error_id,
    )
    failure_location = bad["FailureLocation"]
    bad_body = _receive_exactly_one(ctx, error_queue, _NOTIFY_TIMEOUT_S, "ErrorTopic")

    assert error_id in bad_body, (
        f"the error notification must carry the InferenceId this run minted: {error_id!r} not "
        f"present (first 300 chars: {bad_body[:300]!r})"
    )
    assert failure_location in bad_body, (
        f"the error notification must carry the FailureLocation InvokeEndpointAsync returned: "
        f"{failure_location!r} not present (first 300 chars: {bad_body[:300]!r})"
    )
    assert _invocation_status(bad_body) == "Failed", (
        f"the error notification's invocationStatus must be 'Failed', got "
        f"{_invocation_status(bad_body)!r} (first 300 chars: {bad_body[:300]!r})"
    )
    assert success_id not in bad_body, (
        f"the error notification must describe the FAILED invocation, not the earlier successful "
        f"one: {success_id!r} appeared in it (first 300 chars: {bad_body[:300]!r})"
    )

    # ---- No cross-talk in the other direction either. This one needs NO additional hold, and the
    # reason is a calibration rather than an omission: the error notification above only arrived
    # after a full end-to-end trip on the same wiring, so at least one delivery latency has already
    # elapsed since the failed invocation. A short confirming poll plus the queue-depth observable
    # is therefore already a calibrated absence -- and the error leg is its positive control,
    # proving the path is live rather than dead.
    _assert_queue_stays_empty(
        ctx, success_queue, _CONFIRM_HOLD_S,
        f"SuccessTopic must receive nothing for a FAILED inference (the error notification had "
        f"already completed a full delivery trip on the same wiring, which took {latency_s:.0f}s "
        f"on the success leg, so this absence is calibrated rather than timed out)",
    )


# ===== helpers (self-contained) =====
import base64  # noqa: E402
import json  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import urllib.parse  # noqa: E402
from pathlib import Path  # noqa: E402

from botocore.exceptions import ClientError  # noqa: E402

from fidelity_tests_runner import require_tools  # noqa: E402

#: Async endpoint provisioning.
_ENDPOINT_TIMEOUT_S = 660.0
#: Wait for SageMaker's one-time TestNotification, published when NotificationConfig is set.
_TEST_NOTIFICATION_TIMEOUT_S = 60.0
#: Per-leg wait for a notification to land in SQS: async worker + S3 write + SNS + SQS.
_NOTIFY_TIMEOUT_S = 300.0
#: Absence hold floor for the delivery negative; the real hold is max(3L, this).
_MIN_HOLD_S = 60.0
#: Ceiling on that hold. Exceeding it is reported as a BUDGET failure, never silently shortened.
_MAX_HOLD_S = 150.0
#: The confirming poll for the second, already-calibrated absence.
_CONFIRM_HOLD_S = 25.0
#: docker build + ECR push.
_BUILD_TIMEOUT_S = 360.0
#: Bounded window for IAM role propagation to SageMaker. A retry, never a bare sleep.
_IAM_PROPAGATION_TIMEOUT_S = 120.0

_APP_PY_SOURCE = r'''
import http.server
import socketserver


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/ping" else 404)
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length) if length else b""
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


class ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    ThreadingServer(("0.0.0.0", 8080), Handler).serve_forever()
'''

_DOCKERFILE_SOURCE = """FROM python:3.11-slim
COPY app.py /app.py
EXPOSE 8080
ENTRYPOINT ["python", "/app.py"]
"""


def _run_cmd(cmd, env, cwd=None, input_text=None, timeout_s=_BUILD_TIMEOUT_S):
    proc = subprocess.run(
        cmd, env=env, cwd=cwd, input=input_text,
        capture_output=True, text=True, timeout=timeout_s,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"command failed: {' '.join(cmd)} (rc={proc.returncode})\n"
            f"stdout={proc.stdout[-800:]}\nstderr={proc.stderr[-800:]}"
        )
    return proc.stdout


def _build_and_push_echo_image(ctx) -> str:
    env = ctx.subprocess_env()
    ecr = ctx.client("ecr")
    repo_name = ctx.unique_name("sim2real-smas-echo-").lower()
    created = ecr.create_repository(
        repositoryName=repo_name,
        tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=repo_name, force=True))
    repo_uri = created["repository"]["repositoryUri"]
    # The registry host is the one the target published; ctx.endpoint_url keeps it on the target.
    registry = urllib.parse.urlsplit(ctx.endpoint_url(repo_uri.split("/")[0])).netloc
    image_uri = f"{registry}/{repo_uri.split('/', 1)[1]}:latest"
    with tempfile.TemporaryDirectory() as build_dir:
        build_path = Path(build_dir)
        (build_path / "Dockerfile").write_text(_DOCKERFILE_SOURCE)
        (build_path / "app.py").write_text(_APP_PY_SOURCE)
        _run_cmd(["docker", "build", "-t", image_uri, "."], env=env, cwd=build_dir)
        password = _run_cmd(
            ["aws", "ecr", "get-login-password", "--region", ctx.region], env=env
        ).strip()
        _run_cmd(
            ["docker", "login", "--username", "AWS", "--password-stdin", registry],
            env=env, input_text=password,
        )
        _run_cmd(["docker", "push", image_uri], env=env)
    return image_uri


def _create_bucket(ctx) -> str:
    """Created in-check, create-or-adopt, so the check works on an account that has nothing."""
    s3 = ctx.client("s3")
    account = ctx.client("sts").get_caller_identity()["Account"]
    name = ctx.unique_name(f"sim2real-smas-{account}-").lower()
    kwargs = {"Bucket": name}
    # Global S3 CreateBucket quirk, not a region assumption about the check: an explicit
    # LocationConstraint=us-east-1 is itself REJECTED there, so the param is omitted only for
    # that one region and passed for every other.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    try:
        s3.create_bucket(**kwargs)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
            raise
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": "sim2real-check", "Value": CHECK}]}
    )
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    return name


def _empty_and_delete_bucket(ctx, name: str) -> None:
    s3 = ctx.client("s3")
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=name, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=name)


def _topic_with_queue(ctx, label: str) -> tuple[str, str]:
    """One SNS topic with one dedicated SQS queue subscribed. Separate queues per topic is what
    makes 'the success event went to SuccessTopic and NOT to ErrorTopic' separately countable."""
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name(f"sim2real-smas-{label}-"),
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=topic_arn))

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-smas-{label}-q-"),
        tags={"sim2real-check": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=queue_url))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps(policy)})
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True
    )["SubscriptionArn"]
    ctx.on_cleanup(lambda: sns.unsubscribe(SubscriptionArn=sub_arn))
    return topic_arn, queue_url


def _create_execution_role(ctx, bucket: str, topic_arns: list[str]) -> str:
    """The managed SageMaker policy plus an EXPLICIT inline grant for the two topics and the
    bucket, so a missing sns:Publish surfaces as a policy defect rather than as a mystery absence."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-smas-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sagemaker.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    managed = "arn:aws:iam::aws:policy/AmazonSageMakerFullAccess"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=managed)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=managed))

    inline_name = "sim2real-async-notify"
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=inline_name,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arns},
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
                    "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                },
            ],
        }),
    )
    ctx.on_cleanup(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=inline_name)
    )
    return iam.get_role(RoleName=role_name)["Role"]["Arn"]


def _retry_while_role_propagates(fn, timeout_s: float, what: str):
    """SageMaker validates ExecutionRoleArn synchronously against IAM on BOTH CreateModel and
    CreateEndpoint, and either can be called before a just-created role has propagated. Bounded
    retry, never a bare sleep."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return fn()
        except ClientError as exc:
            msg = str(exc)
            transient = (
                "AccessDenied" in msg
                or "cannot be assumed" in msg
                or "not authorized" in msg
                or "role exists" in msg
            )
            if not transient or time.monotonic() >= deadline:
                raise AssertionError(
                    f"{what} did not succeed within {timeout_s}s of role creation; last error: "
                    f"{exc}"
                ) from exc
            time.sleep(5)


def _deploy_async_endpoint(
    ctx, image_uri: str, role_arn: str, bucket: str, success_topic: str, error_topic: str
) -> str:
    sm = ctx.client("sagemaker")
    model_name = ctx.unique_name("sim2real-smas-model-")
    _retry_while_role_propagates(
        lambda: sm.create_model(
            ModelName=model_name,
            PrimaryContainer={"Image": image_uri},
            ExecutionRoleArn=role_arn,
            Tags=[{"Key": "sim2real-check", "Value": CHECK}],
        ),
        _IAM_PROPAGATION_TIMEOUT_S,
        "CreateModel",
    )
    ctx.on_cleanup(lambda: sm.delete_model(ModelName=model_name))

    config_name = ctx.unique_name("sim2real-smas-cfg-")
    async_config = {
        "OutputConfig": {
            "S3OutputPath": f"s3://{bucket}/async-output/",
            # On real AWS, InvokeEndpointAsync returns OutputLocation/
            # FailureLocation as HTTP response headers, and boto3 omits a header's key entirely
            # when SageMaker does not send it. Without an explicit S3FailurePath, SageMaker never
            # sends the FailureLocation header at all, so `bad["FailureLocation"]` raised KeyError
            # -- not an assertion failure. S3FailurePath is documented optional; a real caller who
            # wants failure locations tracked sets it, which the error-topic leg needs.
            "S3FailurePath": f"s3://{bucket}/async-failures/",
            "NotificationConfig": {
                "SuccessTopic": success_topic,
                "ErrorTopic": error_topic,
                # Enum values are exactly those of
                # com.amazonaws.sagemaker#AsyncNotificationTopicTypes.
                "IncludeInferenceResponseIn": ["SUCCESS_NOTIFICATION_TOPIC"],
            },
        }
    }
    sm.create_endpoint_config(
        EndpointConfigName=config_name,
        ProductionVariants=[{
            "VariantName": "AllTraffic",
            "ModelName": model_name,
            "InitialInstanceCount": 1,
            "InstanceType": "ml.m5.large",
            "InitialVariantWeight": 1.0,
        }],
        AsyncInferenceConfig=async_config,
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: sm.delete_endpoint_config(EndpointConfigName=config_name))

    stored = sm.describe_endpoint_config(EndpointConfigName=config_name)
    stored_notify = stored["AsyncInferenceConfig"]["OutputConfig"]["NotificationConfig"]
    assert stored_notify["SuccessTopic"] == success_topic, (
        f"the config must store the success topic verbatim: expected {success_topic!r}, got "
        f"{stored_notify.get('SuccessTopic')!r}"
    )
    assert stored_notify["ErrorTopic"] == error_topic, (
        f"the config must store the error topic verbatim: expected {error_topic!r}, got "
        f"{stored_notify.get('ErrorTopic')!r}"
    )
    assert stored_notify["IncludeInferenceResponseIn"] == ["SUCCESS_NOTIFICATION_TOPIC"], (
        f"the config must store IncludeInferenceResponseIn verbatim: expected "
        f"['SUCCESS_NOTIFICATION_TOPIC'], got {stored_notify.get('IncludeInferenceResponseIn')!r}"
    )

    endpoint_name = ctx.unique_name("sim2real-smas-ep-")
    _retry_while_role_propagates(
        lambda: sm.create_endpoint(
            EndpointName=endpoint_name,
            EndpointConfigName=config_name,
            Tags=[{"Key": "sim2real-check", "Value": CHECK}],
        ),
        _IAM_PROPAGATION_TIMEOUT_S,
        "CreateEndpoint",
    )
    ctx.on_cleanup(lambda: sm.delete_endpoint(EndpointName=endpoint_name))

    deadline = time.monotonic() + _ENDPOINT_TIMEOUT_S
    last = None
    while time.monotonic() < deadline:
        last = sm.describe_endpoint(EndpointName=endpoint_name)
        if last["EndpointStatus"] == "InService":
            return endpoint_name
        if last["EndpointStatus"] in ("Failed", "OutOfService", "UpdateRollbackFailed"):
            raise AssertionError(
                f"async endpoint {endpoint_name} reached terminal-bad status "
                f"{last['EndpointStatus']}: {last.get('FailureReason')}"
            )
        time.sleep(2)
    raise AssertionError(
        f"async endpoint {endpoint_name} did not reach InService within {_ENDPOINT_TIMEOUT_S}s; "
        f"last status {last['EndpointStatus'] if last else 'unknown'}"
    )


def _drain_test_notification(ctx, queue_url: str, label: str) -> None:
    """Drain SageMaker's one-time `TestNotification`, published to this topic when the async
    NotificationConfig was set, before any invocation exists to generate a real one. Asserts its
    shape rather than discarding blindly, so a change in this contract is caught rather than
    silently absorbed."""
    sqs = ctx.client("sqs")
    deadline = time.monotonic() + _TEST_NOTIFICATION_TIMEOUT_S
    while time.monotonic() < deadline:
        resp = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=1, WaitTimeSeconds=20)
        messages = resp.get("Messages", [])
        if not messages:
            continue
        envelope = json.loads(messages[0]["Body"])
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=messages[0]["ReceiptHandle"])
        inner = json.loads(envelope["Message"])
        assert inner.get("eventSource") == "aws:sagemaker" and (
            inner.get("eventName") == "TestNotification"
        ), (
            f"{label}: expected SageMaker's one-time TestNotification while draining ahead of the "
            f"real invocation legs, got {envelope['Message'][:300]!r}"
        )
        return
    raise AssertionError(
        f"{label}: SageMaker's TestNotification did not arrive within "
        f"{_TEST_NOTIFICATION_TIMEOUT_S}s of the NotificationConfig being set"
    )


def _receive_exactly_one(ctx, queue_url: str, timeout_s: float, label: str) -> str:
    """Long-poll until exactly one notification is delivered, then assert nothing else is queued
    behind it. Returns the SNS envelope's `Message` payload -- the SNS->SQS envelope shape is
    stable and documented, so unwrapping it is not one of this check's hypotheses.

    Raises on timeout: an absent notification is a FAIL, never a skip."""
    sqs = ctx.client("sqs")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = sqs.receive_message(
            QueueUrl=queue_url,
            MaxNumberOfMessages=10,
            WaitTimeSeconds=20,
            AttributeNames=["ApproximateReceiveCount"],
        )
        messages = resp.get("Messages", [])
        if not messages:
            continue
        assert len(messages) == 1, (
            f"{label}: exactly one notification expected for one invocation, got {len(messages)} "
            f"in a single receive"
        )
        envelope = json.loads(messages[0]["Body"])
        sqs.delete_message(
            QueueUrl=queue_url, ReceiptHandle=messages[0]["ReceiptHandle"]
        )
        assert "Message" in envelope, (
            f"{label}: an SNS->SQS delivery must carry a 'Message' member; got "
            f"{sorted(envelope)}"
        )
        # Nothing may be queued behind it: one invocation, one notification.
        leftovers = sqs.receive_message(
            QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5
        ).get("Messages", [])
        assert leftovers == [], (
            f"{label}: a single invocation must publish a single notification; {len(leftovers)} "
            f"further message(s) were queued behind it (first 300 chars: "
            f"{leftovers[0]['Body'][:300]!r})"
        )
        return envelope["Message"]
    raise AssertionError(
        f"{label}: no notification was delivered to the consumer within {timeout_s}s"
    )


def _assert_queue_stays_empty(ctx, queue_url: str, hold_s: float, why: str) -> None:
    """Calibrated window: hold for a duration derived from the positive control's MEASURED
    latency on the same wiring, and assert TWO independent observables -- an empty long-poll
    receive and ApproximateNumberOfMessages == '0'."""
    sqs = ctx.client("sqs")
    deadline = time.monotonic() + hold_s
    while time.monotonic() < deadline:
        # Each iteration is itself a 20 s long poll, so the hold is spent watching rather than
        # sleeping -- and any arrival is caught the moment it happens.
        messages = sqs.receive_message(
            QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=20
        ).get("Messages", [])
        assert messages == [], (
            f"{why}; but {len(messages)} message(s) arrived. First body (300 chars): "
            f"{messages[0]['Body'][:300]!r}"
        )
    attrs = sqs.get_queue_attributes(
        QueueUrl=queue_url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    assert attrs["ApproximateNumberOfMessages"] == "0", (
        f"{why}; ApproximateNumberOfMessages is {attrs['ApproximateNumberOfMessages']!r}"
    )
    assert attrs["ApproximateNumberOfMessagesNotVisible"] == "0", (
        f"{why}; ApproximateNumberOfMessagesNotVisible is "
        f"{attrs['ApproximateNumberOfMessagesNotVisible']!r}"
    )


def _response_body_bytes(message: str) -> bytes:
    """On real AWS, IncludeInferenceResponseIn=['SUCCESS_NOTIFICATION_TOPIC'] does not inline the
    container's response as text -- it nests it in `responseBody`, BASE64-encoded."""
    parsed = json.loads(message)
    assert "responseBody" in parsed, (
        f"the notification body must carry a 'responseBody' member when "
        f"IncludeInferenceResponseIn asks for it; got {sorted(parsed)}"
    )
    response_body = parsed["responseBody"]
    assert response_body.get("encoding") == "BASE64", (
        f"responseBody.encoding must be 'BASE64', got {response_body.get('encoding')!r} "
        f"(responseBody: {response_body})"
    )
    return base64.b64decode(response_body["content"])


def _invocation_status(message: str) -> str:
    """The notification's own verdict. Hard-subscripted so a target that omits it fails loudly.
    The key is asserted LAST so the substring assertions above grade independently of it."""
    parsed = json.loads(message)
    assert "invocationStatus" in parsed, (
        f"the notification body must carry an 'invocationStatus' member; got {sorted(parsed)}"
    )
    return parsed["invocationStatus"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

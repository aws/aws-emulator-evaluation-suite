"""async-completed-request-notifies-router-success-topic-and-endpoint-topic."""
from __future__ import annotations

import base64
import json
import pathlib
import shutil
import subprocess
import tempfile
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "async-completed-request-notifies-router-success-topic-and-endpoint-topic"
GROUP = "eventing"
SERVICES = ["sagemaker-inference-router-runtime", "sns"]

_TARGET = "async-scorer"
_ENDPOINT_READY_S = 1200.0
_RESULT_WAIT_S = 600.0
_BASE_IMAGE = (
    "public.ecr.aws/lambda/python:3.12"
    "@sha256:238f6bfd2c1c188aff3955c2f7ceb767fe9da1b3597d84264426a11690fcf2d7"
)

# The model server: /ping answers healthy and /invocations returns the sum of the posted values
# beside the nonce it was sent, so the output can only come from this container.
_SERVER = '''
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def _reply(self, code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._reply(200 if self.path == "/ping" else 404, {})

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        doc = json.loads(self.rfile.read(size) or b"{}")
        self._reply(200, {"total": sum(doc.get("values", [])), "nonce": doc.get("nonce")})

    def log_message(self, *args):
        sys.stderr.write("request served\\n")


ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return max(30.0, min(cap, left - 120.0))


def _sh(cmd: list, env: dict, cwd=None, stdin=None) -> None:
    done = subprocess.run(cmd, env=env, cwd=cwd, input=stdin, capture_output=True, text=True,
                          timeout=600)
    if done.returncode != 0:
        raise AssertionError(f"{cmd[0]} {cmd[1]} exited {done.returncode}: {done.stderr[-600:]}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still reappearing after {budget_s}s")
            time.sleep(2.0)


def _endpoint_gone(sm, name: str, budget_s: float) -> None:
    try:
        sm.delete_endpoint(EndpointName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sm.describe_endpoint(EndpointName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint still readable {budget_s}s after DeleteEndpoint")
        time.sleep(2.0)


def _router_gone(sm, name: str, budget_s: float) -> None:
    """Wait out any change in flight, delete the router, then wait until it no longer reads."""
    deadline = time.monotonic() + budget_s
    deleted = False
    while True:
        try:
            status = sm.describe_inference_router(InferenceRouterName=name)["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        if not deleted and status not in ("Creating", "Updating", "Deleting"):
            try:
                sm.delete_inference_router(InferenceRouterName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFound":
                    raise
            deleted = True
        if time.monotonic() > deadline:
            raise AssertionError(f"router still {status!r} {budget_s}s into its teardown")
        time.sleep(2.0)


def _topic_queue(ctx, sqs, sns, label: str) -> tuple:
    """A new topic with a new queue subscribed to it; returns (topic_arn, queue_url)."""
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-xsvc-irr-{label}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    topic = sns.create_topic(Name=ctx.unique_name(f"sim2real-xsvc-irr-{label}-"),
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic: sns.delete_topic(TopicArn=t), "NotFound"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": qarn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}],
    })})
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=qarn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    return topic, url


def _drain(sqs, url: str, wait_s: int = 2) -> list:
    """The SNS envelopes one receive returns, each deleted once read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=wait_s)
    out = []
    for m in got.get("Messages", []):
        out.append(json.loads(m["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


def _await(sqs, url: str, match, budget_s: float, what: str) -> list:
    """Poll ``url`` until some envelope satisfies ``match``; returns every envelope seen."""
    deadline = time.monotonic() + budget_s
    seen: list = []
    while True:
        seen.extend(_drain(sqs, url))
        if any(match(e) for e in seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"no {what} within {budget_s:.0f}s; envelopes seen: {seen!r}")


def _prove_wiring(ctx, sns, sqs, topic: str, url: str) -> str:
    """Publish straight to ``topic`` and wait for it at ``url``; returns the probe text."""
    probe = ctx.unique_name("wiring-probe-")
    sns.publish(TopicArn=topic, Message=probe)
    _await(sqs, url, lambda e: e.get("Message") == probe, _budget(ctx, 120.0),
           "direct publish on the error topic")
    return probe


def _s3_parts(uri: str) -> tuple:
    assert uri.startswith("s3://"), f"location {uri!r} is not an s3:// URI"
    bucket, _, key = uri[len("s3://"):].partition("/")
    return bucket, key


def _read_object(s3, bucket: str, key: str):
    try:
        return s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchKey":
            return None
        raise


def _execution_role(ctx, iam, bucket: str, topics: list) -> str:
    """A role the endpoint runs under: pull its image, read input, write output, publish."""
    name = ctx.unique_name("sim2real-xsvc-irr-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "sagemaker.amazonaws.com"}}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    iam.put_role_policy(RoleName=name, PolicyName="serve-async", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": "*",
             "Action": ["ecr:GetAuthorizationToken", "ecr:BatchGetImage",
                        "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability",
                        "cloudwatch:PutMetricData"]},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": f"arn:{partition}:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket",
             "Resource": f"arn:{partition}:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "sns:Publish", "Resource": topics},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                        "logs:DescribeLogStreams"],
             "Resource": f"arn:{partition}:logs:*:*:log-group:/aws/sagemaker/*"},
        ],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="serve-async"), "NoSuchEntity"))
    return arn


def _push_image(ctx, ecr, repo: str) -> str:
    """Build the model server on the AWS base image and push it to the check's own repository."""
    uri = ecr.create_repository(repositoryName=repo,
                                tags=[{"Key": "sim2real", "Value": CHECK}])["repository"]["repositoryUri"]
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))
    work = pathlib.Path(tempfile.mkdtemp(prefix="sim2real-irr-"))
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))
    (work / "build").mkdir()
    (work / "build" / "serve.py").write_text(_SERVER)
    (work / "build" / "Dockerfile").write_text(
        f"FROM {_BASE_IMAGE}\n"
        "COPY serve.py /opt/serve.py\n"
        'ENTRYPOINT ["/var/lang/bin/python3", "/opt/serve.py"]\n'
    )
    env = ctx.subprocess_env()
    host, _, path = uri.partition("/")
    # The daemon pushes to the registry host the target published, as the target routes it.
    registry = urllib.parse.urlsplit(ctx.endpoint_url(host)).netloc
    pushed = f"{registry}/{path}:serve"
    auth = ecr.get_authorization_token()["authorizationData"][0]
    user, secret = base64.b64decode(auth["authorizationToken"]).decode().split(":", 1)
    _sh(["docker", "build", "--platform", "linux/amd64", "-t", pushed, "."], env,
        cwd=str(work / "build"))
    _sh(["docker", "login", "--username", user, "--password-stdin", registry], env, stdin=secret)
    _sh(["docker", "push", pushed], env)
    _sh(["docker", "rmi", pushed], env)
    return f"{uri}:serve"


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api", "dp:native",
      "plane:data")
def run(ctx) -> None:
    """A routed async request the endpoint completes writes the model's answer to the returned
    OutputLocation and sends one SuccessTopic notification, none to the ErrorTopic; the endpoint's
    own success topic, notified for a direct request, gets nothing for the routed one.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/inference-router-async.html
    """
    require_tools("docker")
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    ecr = ctx.client("ecr")
    logs = ctx.client("logs")
    runtime = ctx.client("sagemaker-inference-router-runtime")
    smrt = ctx.client("sagemaker-runtime")

    bucket = ctx.unique_name("sim2real-xsvc-irr-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))

    router_ok, router_ok_url = _topic_queue(ctx, sqs, sns, "rok")
    router_err, router_err_url = _topic_queue(ctx, sqs, sns, "rerr")
    # The error wiring is shown to deliver, so a silent queue later means no notification.
    probe = _prove_wiring(ctx, sns, sqs, router_err, router_err_url)
    endpoint_ok, endpoint_ok_url = _topic_queue(ctx, sqs, sns, "eok")
    endpoint_err, _ = _topic_queue(ctx, sqs, sns, "eerr")

    role_arn = _execution_role(ctx, iam, bucket, [endpoint_ok, endpoint_err])
    image = _push_image(ctx, ecr, ctx.unique_name("sim2real-xsvc-irr-").lower())

    model = ctx.unique_name("sim2real-xsvc-irr-model-")
    for attempt in range(10):
        try:
            sm.create_model(ModelName=model, ExecutionRoleArn=role_arn,
                            PrimaryContainer={"Image": image},
                            Tags=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            # A new role is refused as not assumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    ctx.on_cleanup(_teardown(lambda: sm.delete_model(ModelName=model), "ValidationException"))

    config = ctx.unique_name("sim2real-xsvc-irr-cfg-")
    sm.create_endpoint_config(
        EndpointConfigName=config,
        ProductionVariants=[{"VariantName": "AllTraffic", "ModelName": model,
                             "InstanceType": "ml.m5.large", "InitialInstanceCount": 1}],
        AsyncInferenceConfig={"OutputConfig": {
            "S3OutputPath": f"s3://{bucket}/endpoint-output/",
            "S3FailurePath": f"s3://{bucket}/endpoint-failure/",
            "NotificationConfig": {"SuccessTopic": endpoint_ok, "ErrorTopic": endpoint_err},
        }},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: sm.delete_endpoint_config(EndpointConfigName=config),
                             "ValidationException"))

    endpoint = ctx.unique_name("sim2real-xsvc-irr-ep-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/sagemaker/Endpoints/{endpoint}"))
    endpoint_arn = sm.create_endpoint(EndpointName=endpoint, EndpointConfigName=config,
                                      Tags=[{"Key": "sim2real", "Value": CHECK}])["EndpointArn"]
    ctx.on_cleanup(lambda: _endpoint_gone(sm, endpoint, _budget(ctx, 600.0)))
    deadline = time.monotonic() + _budget(ctx, _ENDPOINT_READY_S)
    while True:
        desc = sm.describe_endpoint(EndpointName=endpoint)
        if desc["EndpointStatus"] in ("InService", "Failed"):
            break
        assert time.monotonic() < deadline, f"endpoint still {desc['EndpointStatus']!r}"
        time.sleep(2.0)
    assert desc["EndpointStatus"] == "InService", (
        f"endpoint ended {desc['EndpointStatus']!r}: {desc.get('FailureReason')!r}")

    router = ctx.unique_name("sim2real-xsvc-irr-")
    sm.create_inference_router(
        InferenceRouterName=router,
        RoutingTargets=[{
            "Name": _TARGET,
            "Destinations": [{"ResourceArn": endpoint_arn}],
            "AsyncInferenceConfig": {"OutputConfig": {
                "S3OutputPath": f"s3://{bucket}/router-output/",
                "S3FailurePath": f"s3://{bucket}/router-failure/",
                "NotificationConfig": {"SuccessTopic": router_ok, "ErrorTopic": router_err},
            }},
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _router_gone(sm, router, _budget(ctx, 600.0)))
    deadline = time.monotonic() + _budget(ctx, 600.0)
    while True:
        status = sm.describe_inference_router(InferenceRouterName=router)["Status"]
        if status in ("InService", "Failed"):
            break
        assert time.monotonic() < deadline, f"router still {status!r} at its deadline"
        time.sleep(2.0)
    assert status == "InService", f"router over an InService async endpoint ended {status!r}"

    nonce = ctx.unique_name("n-")
    values = [int(c, 36) for c in nonce[-6:]]
    s3.put_object(Bucket=bucket, Key="input/request.json",
                  Body=json.dumps({"values": values, "nonce": nonce}).encode("utf-8"),
                  ContentType="application/json")
    inference_id = ctx.unique_name("req-")
    input_uri = f"s3://{bucket}/input/request.json"
    sent_at = time.monotonic()
    resp = runtime.invoke_inference_router_async(
        InferenceRouterName=router, RoutingTargetName=_TARGET, InputLocation=input_uri,
        ContentType="application/json", InferenceId=inference_id,
    )
    assert resp["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"InvokeInferenceRouterAsync answered {resp['ResponseMetadata']['HTTPStatusCode']!r}")
    assert resp["InferenceId"] == inference_id, (
        f"response InferenceId {resp['InferenceId']!r}, sent {inference_id!r}")
    out_bucket, out_key = _s3_parts(resp["OutputLocation"])
    assert out_bucket == bucket and out_key.startswith("router-output/"), (
        f"OutputLocation {resp['OutputLocation']!r} is not under the target's S3OutputPath")

    def names_request(env) -> bool:
        return json.loads(env["Message"]).get("inferenceId") == inference_id

    seen = _await(sqs, router_ok_url, names_request, _budget(ctx, _RESULT_WAIT_S),
                  "router SuccessTopic notification")
    latency = time.monotonic() - sent_at
    ours = [e for e in seen if names_request(e)]
    event = json.loads(ours[0]["Message"])
    assert (event["eventName"], event["invocationStatus"]) == ("InferenceResult", "Completed"), (
        f"router SuccessTopic event is {event!r}")
    assert event["requestParameters"]["inputLocation"] == input_uri, (
        f"router event names input {event['requestParameters']!r}, sent {input_uri!r}")
    assert event["responseParameters"]["outputLocation"] == resp["OutputLocation"], (
        f"router event names output {event['responseParameters']!r}, "
        f"the call returned {resp['OutputLocation']!r}")

    body = _read_object(s3, out_bucket, out_key)
    assert body is not None, f"no output object at {resp['OutputLocation']!r} after the notification"
    assert json.loads(body) == {"total": sum(values), "nonce": nonce}, (
        f"output object holds {body!r}, expected total {sum(values)} and nonce {nonce!r}")

    # Control on the same endpoint: a direct async request notifies the endpoint's own topic.
    direct_uri = f"s3://{bucket}/input/direct.json"
    s3.put_object(Bucket=bucket, Key="input/direct.json",
                  Body=json.dumps({"values": values, "nonce": nonce}).encode("utf-8"),
                  ContentType="application/json")
    direct_at = time.monotonic()
    smrt.invoke_endpoint_async(EndpointName=endpoint, InputLocation=direct_uri,
                               ContentType="application/json")

    def endpoint_result(env, uri: str) -> bool:
        msg = json.loads(env["Message"])
        return (msg.get("eventName") == "InferenceResult"
                and msg.get("requestParameters", {}).get("inputLocation") == uri)

    on_endpoint = _await(sqs, endpoint_ok_url, lambda e: endpoint_result(e, direct_uri),
                         _budget(ctx, _RESULT_WAIT_S), "endpoint topic InferenceResult for a direct request")
    direct_latency = time.monotonic() - direct_at
    ep_event = json.loads(next(e for e in on_endpoint if endpoint_result(e, direct_uri))["Message"])
    assert ep_event["invocationStatus"] == "Completed", f"endpoint topic event is {ep_event!r}"

    # One notification per request: nothing for it on the ErrorTopic, and one distinct
    # SuccessTopic message, held over three times the success latency.
    window_end = time.monotonic() + max(10.0, 3.0 * latency, 3.0 * direct_latency)
    errors, more_ok = [], []
    routed_on_endpoint = [e for e in on_endpoint if endpoint_result(e, input_uri)]
    while time.monotonic() < window_end:
        wait_s = int(min(10.0, max(1.0, window_end - time.monotonic())))
        errors.extend(e for e in _drain(sqs, router_err_url, wait_s) if e.get("Message") != probe)
        more_ok.extend(e for e in _drain(sqs, router_ok_url, wait_s) if names_request(e))
        routed_on_endpoint.extend(
            e for e in _drain(sqs, endpoint_ok_url, wait_s) if endpoint_result(e, input_uri))
    assert errors == [], f"the router ErrorTopic was notified for a completed request: {errors!r}"
    assert routed_on_endpoint == [], (
        f"the endpoint's own topic was notified for the routed request: {routed_on_endpoint!r}")
    distinct = {e["MessageId"] for e in ours + more_ok}
    assert len(distinct) == 1, f"{len(distinct)} distinct SuccessTopic notifications: {ours + more_ok!r}"
    routed_out = s3.list_objects_v2(Bucket=bucket, Prefix="router-output/").get("Contents", [])
    assert [o["Key"] for o in routed_out] == [out_key], (
        f"router output prefix holds {[o['Key'] for o in routed_out]!r}, expected only {out_key!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

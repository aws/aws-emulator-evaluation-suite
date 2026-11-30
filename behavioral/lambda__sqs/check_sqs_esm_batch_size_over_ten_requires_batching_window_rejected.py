"""sqs-esm-batch-size-over-ten-requires-batching-window-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-esm-batch-size-over-ten-requires-batching-window-rejected"
GROUP = "event-source-mapping"
SERVICES = ['lambda', 'sqs']

_NOOP = 'def handler(event, context):\n    return {}\n'
_NEEDS_WINDOW = ("Maximum batch window in seconds must be greater than 0 if maximum batch size is "
                 "greater than 10")

@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On a standard queue, CreateEventSourceMapping and UpdateEventSourceMapping refuse a
    BatchSize above 10 without a MaximumBatchingWindowInSeconds of at least 1, and accept it with one."""
    sqs = ctx.client("sqs")
    lam = ctx.client("lambda")
    src = _queue(ctx, sqs, "sim2real-esm-bw-")
    role = _create_role(ctx, [{"Effect": "Allow", "Action": [
        "sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"], "Resource": src["arn"]}])
    fn = _create_function(ctx, role, _NOOP)

    def refuse():
        resp = lam.create_event_source_mapping(EventSourceArn=src["arn"], FunctionName=fn, BatchSize=11)
        ctx.on_cleanup(lambda: _delete_esm(ctx, lam, resp["UUID"]))
        return resp

    code, msg = _error(refuse)
    assert (code, msg) == ("InvalidParameterValueException", _NEEDS_WINDOW), (
        f"BatchSize=11 with no batching window gave {code!r} {msg!r}")
    assert _mapping_count(lam, fn) == 0, "the refused create left a mapping behind"

    uuid_ = _create_esm(ctx, src["arn"], fn, BatchSize=10)
    _poll(ctx, lambda: lam.get_event_source_mapping(UUID=uuid_)["State"], lambda s: s == "Enabled",
          timeout_s=90, interval_s=3, description="mapping Enabled")
    code, msg = _error(lambda: lam.update_event_source_mapping(UUID=uuid_, BatchSize=20))
    assert code == "InvalidParameterValueException", (
        f"updating to BatchSize=20 with a 0 s batching window gave {code!r} {msg!r}")

    lam.update_event_source_mapping(UUID=uuid_, BatchSize=20, MaximumBatchingWindowInSeconds=1)
    m = _poll(ctx, lambda: lam.get_event_source_mapping(UUID=uuid_), lambda m: m["State"] == "Enabled",
              timeout_s=90, interval_s=3, description="mapping Enabled after update")
    assert (m["BatchSize"], m["MaximumBatchingWindowInSeconds"]) == (20, 1), f"mapping reads {m!r}"


def _budget_s(ctx, cap_s: float) -> float:
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll(ctx, probe, predicate, *, timeout_s, interval_s, description):
    """Poll probe() until predicate(result) holds; raise TimeoutError at the capped deadline."""
    timeout_s = _budget_s(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise TimeoutError(f"{description} not met within {timeout_s:.0f}s; last saw {last!r}")
        time.sleep(interval_s)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _queue(ctx, sqs, prefix: str, attrs: dict | None = None, fifo: bool = False) -> dict:
    """Create a queue (teardown registered) and return its name, url and arn."""
    name = ctx.unique_name(prefix) + (".fifo" if fifo else "")
    attributes = dict(attrs or {})
    if fifo:
        attributes["FifoQueue"] = "true"
    url = sqs.create_queue(QueueName=name, Attributes=attributes,
                           tags={"sim2real-check": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return {"name": name, "url": url, "arn": arn}


def _create_role(ctx, statements: list[dict]) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-role-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {
        "Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="sim2real-inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="sim2real-inline"),
                             "NoSuchEntity"))
    return role["Arn"]


def _create_function(ctx, role_arn: str, source: str, env: dict | None = None) -> str:
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-fn-")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{name}"))
    kwargs = dict(FunctionName=name, Runtime="python3.13", Handler="index.handler", Role=role_arn,
                  Code={"ZipFile": buf.getvalue()}, Timeout=10, MemorySize=128,
                  Tags={"sim2real": CHECK}, Environment={"Variables": env or {}})

    def create():
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "InvalidParameterValueException" and "cannot be assumed" in err["Message"]:
                return None
            raise

    _poll(ctx, create, lambda r: r is not None, timeout_s=90, interval_s=3,
          description="CreateFunction accepts the fresh execution role")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    _poll(ctx, lambda: lam.get_function_configuration(FunctionName=name).get("State"),
          lambda s: s == "Active", timeout_s=90, interval_s=3, description=f"function {name} Active")
    return name


def _create_esm(ctx, source_arn: str, function_name: str, **kwargs) -> str:
    lam = ctx.client("lambda")
    uuid_ = lam.create_event_source_mapping(EventSourceArn=source_arn, FunctionName=function_name,
                                            **kwargs)["UUID"]
    ctx.on_cleanup(lambda: _delete_esm(ctx, lam, uuid_))
    return uuid_


def _delete_esm(ctx, lam, uuid_: str) -> None:
    """Delete the mapping, then wait until Lambda no longer knows it; deletion is asynchronous."""
    deadline = time.monotonic() + _budget_s(ctx, 120)
    while True:
        try:
            lam.delete_event_source_mapping(UUID=uuid_)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or time.monotonic() >= deadline:
                raise
        time.sleep(3)
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid_)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise TimeoutError(f"event source mapping {uuid_} still present after delete")
        time.sleep(3)


def _mapping_count(lam, function_name: str) -> int:
    return len(lam.list_event_source_mappings(FunctionName=function_name)["EventSourceMappings"])


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

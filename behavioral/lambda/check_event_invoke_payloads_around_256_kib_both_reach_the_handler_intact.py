"""event-invoke-payloads-around-256-kib-both-reach-the-handler-intact."""
from __future__ import annotations

import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-invoke-payloads-around-256-kib-both-reach-the-handler-intact"
GROUP = "payload_limits"
SERVICES = ["lambda"]

_KIB_256 = 256 * 1024
_SOURCE = (
    "import hashlib, json\n"
    "def handler(event, context):\n"
    "    body = event['body']\n"
    "    print(json.dumps({'probe': event['probe'], 'body_chars': len(body),\n"
    "                      'body_sha256': hashlib.sha256(body.encode()).hexdigest()}))\n"
    "    return None\n"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_UNASSUMABLE = "The role defined for the function cannot be assumed by Lambda."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _event(probe: str, total: int) -> tuple[bytes, dict]:
    """A JSON event exactly ``total`` bytes long and the record its handler should log."""
    shell = json.dumps({"probe": probe, "body": ""}, separators=(",", ":")).encode()
    body = "k" * (total - len(shell))
    raw = json.dumps({"probe": probe, "body": body}, separators=(",", ":")).encode()
    assert len(raw) == total, f"built a {len(raw)}-byte event, wanted exactly {total}"
    return raw, {"probe": probe, "body_chars": len(body),
                 "body_sha256": hashlib.sha256(body.encode()).hexdigest()}


def _make_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-ev256-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY), "NoSuchEntity"))
    return arn


def _create(lam, **kwargs):
    """CreateFunction, retried only while the freshly made role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err.get("Message") != _UNASSUMABLE:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # IAM propagation exposes no condition to poll
    raise AssertionError("unreachable")


def _until_active(lam, name: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf["State"] == "Active" and conf.get("LastUpdateStatus") == "Successful":
            return
        assert conf["State"] != "Failed", f"function reached Failed: {conf.get('StateReason')!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"function still {conf['State']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _logged_records(logs, group: str, probes: set[str], budget_s: float) -> dict:
    """The handler's JSON record per probe, polled from the function's log group until all appear."""
    deadline = time.monotonic() + budget_s
    found: dict = {}
    while True:
        try:
            pages = logs.get_paginator("filter_log_events").paginate(
                logGroupName=group, filterPattern='"body_sha256"')
            for page in pages:
                for ev in page["events"]:
                    line = ev["message"].strip()
                    if line.startswith("{"):
                        rec = json.loads(line)
                        if rec.get("probe") in probes:
                            found[rec["probe"]] = rec
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if set(found) == probes:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s:.0f}s the handler logged {sorted(found)!r} of {sorted(probes)!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Event invokes of exactly 256 KiB and 256 KiB plus one byte are both accepted with 202 and each
    reaches the handler byte for byte.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _make_role(ctx, iam)
    fn = ctx.unique_name("sim2real-ev256-fn-")
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    _create(lam, FunctionName=fn, Runtime="python3.12", Handler="app.handler", Role=role_arn,
            Code={"ZipFile": _package()}, Timeout=30, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _until_active(lam, fn, 120.0)

    sizes = {"at-256k": _KIB_256, "past-256k": _KIB_256 + 1}
    want: dict = {}
    for probe, total in sizes.items():
        raw, record = _event(ctx.unique_name(f"{probe}-"), total)
        want[record["probe"]] = record
        resp = lam.invoke(FunctionName=fn, InvocationType="Event", Payload=raw)
        assert resp["StatusCode"] == 202, (
            f"a {total}-byte Event invoke answered {resp['StatusCode']!r}, expected 202"
        )
        assert resp["Payload"].read() == b"", f"a {total}-byte Event invoke returned a body"

    left = ctx.time_left()
    left = 900.0 if left is None else left
    got = _logged_records(logs, group, set(want), max(30.0, min(240.0, left * 0.6)))
    assert got == want, f"the handler received {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""stage-update-rule-for-another-stage-receives-no-events."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "stage-update-rule-for-another-stage-receives-no-events"
GROUP = "eventing"
SERVICES = ["events", "ivs-realtime"]

_CLIP_S = 20


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _owned_arn(ctx, arn, service: str, resource: str) -> str:
    """Require an ARN in this Region and account whose resource part has the documented form."""
    form = rf"arn:aws[a-z-]*:{service}:{re.escape(ctx.region)}:{re.escape(ctx.account)}:{resource}"
    assert isinstance(arn, str) and re.fullmatch(form, arn), (
        f"{service} ARN of {len(arn) if isinstance(arn, str) else type(arn).__name__} chars is not of the form {form!r}"
    )
    return arn


def _bounded(ctx, wanted_s: float) -> float:
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 60.0))


def _read(sqs, url: str) -> list[dict]:
    bodies = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get("Messages", []):
        bodies.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


def _wire(ctx, events, sqs, stage_arn: str, tag: str, own_source: str) -> str:
    """A queue fed by a default-bus rule matching IVS events, and our own source, for one stage."""
    queue_name = ctx.unique_name(f"sim2real-xsvc-{tag}")
    url = sqs.create_queue(
        QueueName=queue_name, Attributes={"VisibilityTimeout": "300"}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue"))
    assert url.endswith(f"/{ctx.account}/{queue_name}"), (
        f"the {len(url)}-char queue URL does not end in the account and the queue name sent"
    )
    queue_arn = _owned_arn(
        ctx, sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"],
        "sqs", re.escape(queue_name),
    )
    rule = ctx.unique_name(f"sim2real-xsvc-{tag}")
    rule_arn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps({"source": ["aws.ivs", own_source], "resources": [stage_arn]}),
        State="ENABLED", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=rule: events.delete_rule(Name=r), "ResourceNotFoundException"))
    _owned_arn(ctx, rule_arn, "events", rf"rule/{re.escape(rule)}")
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"}, "Action": "sqs:SendMessage",
            "Resource": queue_arn, "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    events.put_targets(Rule=rule, Targets=[{"Id": "q", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda r=rule: events.remove_targets(Rule=r, Ids=["q"]), "ResourceNotFoundException"))
    return url


def _own_event_delivered(ctx, events, sqs, url: str, own_source: str, stage_arn: str, nonce: str) -> None:
    """Send our own event naming the stage until it arrives on the queue: the wiring delivers."""
    limit = time.monotonic() + _bounded(ctx, 120)
    sent = 0
    while time.monotonic() <= limit:
        if sent % 5 == 0:
            events.put_events(Entries=[{
                "Source": own_source, "DetailType": "wiring probe", "Detail": json.dumps({"nonce": nonce}),
                "Resources": [stage_arn],
            }])
        sent += 1
        if any(e["source"] == own_source and e["detail"].get("nonce") == nonce for e in _read(sqs, url)):
            return
        time.sleep(2)
    raise AssertionError(f"our own event {nonce!r} never reached the queue for the stage")


@tags("axis:negative-delivery", "cap:c4", "cap:c6", "concern:eventing", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A default-bus rule matching IVS events whose resources name another stage gets none of a
    publisher's Stage Update events, while the rule naming the publishing stage receives them.

    Reference: https://docs.aws.amazon.com/ivs/latest/RealTimeUserGuide/eventbridge.html
    """
    require_tools("ffmpeg")
    ffmpeg = shutil.which("ffmpeg")
    ivs = ctx.client("ivs-realtime")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    live_arn = ivs.create_stage(name=ctx.unique_name("sim2real-xsvc-live"), tags={"sim2real": CHECK})["stage"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=live_arn: ivs.delete_stage(arn=a), "ResourceNotFoundException"))
    _owned_arn(ctx, live_arn, "ivs", r"stage/[a-zA-Z0-9-]+")
    quiet_arn = ivs.create_stage(name=ctx.unique_name("sim2real-xsvc-quiet"), tags={"sim2real": CHECK})["stage"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=quiet_arn: ivs.delete_stage(arn=a), "ResourceNotFoundException"))
    _owned_arn(ctx, quiet_arn, "ivs", r"stage/[a-zA-Z0-9-]+")
    assert quiet_arn != live_arn, "two CreateStage calls answered the same stage ARN"

    own_source = f"sim2real.{ctx.unique_name('wiring')}".lower()
    live_url = _wire(ctx, events, sqs, live_arn, "live", own_source)
    quiet_url = _wire(ctx, events, sqs, quiet_arn, "quiet", own_source)
    _own_event_delivered(ctx, events, sqs, live_url, own_source, live_arn, "live-before")
    _own_event_delivered(ctx, events, sqs, quiet_url, own_source, quiet_arn, "quiet-before")

    ingest = ivs.create_ingest_configuration(
        name=ctx.unique_name("sim2real-xsvc-live"), stageArn=live_arn, ingestProtocol="RTMPS",
        tags={"sim2real": CHECK},
    )["ingestConfiguration"]
    ingest_arn = ingest["arn"]
    ctx.on_cleanup(_teardown(
        lambda a=ingest_arn: ivs.delete_ingest_configuration(arn=a, force=True), "ResourceNotFoundException"
    ))
    _owned_arn(ctx, ingest_arn, "ivs", r"ingest-configuration/[a-zA-Z0-9-]+")
    rtmps = ivs.get_stage(arn=live_arn)["stage"]["endpoints"]["rtmps"]
    pusher = subprocess.Popen(
        [
            ffmpeg, "-loglevel", "error", "-re",
            "-f", "lavfi", "-i", f"testsrc=d={_CLIP_S}:s=640x360:r=30,format=yuv420p",
            "-f", "lavfi", "-i", f"sine=f=220:d={_CLIP_S}",
            "-c:v", "libx264", "-profile:v", "baseline", "-bf", "0", "-g", "60", "-b:v", "700k",
            "-preset", "veryfast", "-tune", "zerolatency",
            "-c:a", "aac", "-ar", "48000", "-ac", "2", "-b:a", "96k",
            "-f", "flv", f"{ctx.endpoint_url(rtmps)}{ingest['streamKey']}",
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    ctx.on_cleanup(lambda p=pusher: p.kill() if p.poll() is None else None)

    # The control: the live stage's rule receives a Stage Update event of the publisher's.
    stage_updates = {"Participant Published", "Participant Unpublished"}
    began = time.monotonic()
    limit = began + _bounded(ctx, 240)
    control: list[dict] = []
    while not any(e["detail"].get("event_name") in stage_updates for e in control):
        if time.monotonic() > limit:
            raise AssertionError(f"the live stage's rule saw none of {sorted(stage_updates)}; got {control!r}")
        control.extend(e for e in _read(sqs, live_url) if e["source"] == "aws.ivs")
        time.sleep(1)
    latency = time.monotonic() - began
    first = next(e for e in control if e["detail"].get("event_name") in stage_updates)
    assert first["detail-type"] == "IVS Stage Update", f"the control event came as {first['detail-type']!r}"
    assert first["resources"] == [live_arn], f"the control event named resources {first['resources']!r}"

    # The other stage's rule holds nothing from IVS over a window set by the control's latency.
    window = max(10.0, 3 * latency)
    stray: list[dict] = []
    stop = time.monotonic() + min(window, _bounded(ctx, window))
    while time.monotonic() < stop:
        stray.extend(e for e in _read(sqs, quiet_url) if e["source"] == "aws.ivs")
        time.sleep(1)
    assert stray == [], f"{len(stray)} IVS event(s) reached the other stage's rule: {[e['detail'] for e in stray]!r}"

    # That rule still delivers what does match it, so the empty window is the pattern's doing.
    _own_event_delivered(ctx, events, sqs, quiet_url, own_source, quiet_arn, "quiet-after")
    pusher.wait(timeout=_CLIP_S + 60)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

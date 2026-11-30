"""grok-hostport-sixth-use-rejected-transformer-kept."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-hostport-sixth-use-rejected-transformer-kept"
GROUP = "transformer-grok"
SERVICES = ["logs"]

# Five endpoints, one per allowed HOSTPORT use: IPv4 and host names, each with its own port.
ENDPOINTS = [
    ("10.20.0.5", "8080"),
    ("192.168.40.17", "443"),
    ("api.example.com", "9443"),
    ("172.16.3.9", "5432"),
    ("cache-01.example.net", "6379"),
]


def _hostport_match(uses: int) -> str:
    return " -> ".join(f"%{{HOSTPORT:hop{i}}}" for i in range(uses))


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call was accepted: {answer!r}")


def _drop_group(logs, name: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """A grok match may use HOSTPORT five times: a sixth use is refused by PutTransformer, the
    stored five-use transformer stays in force, and it still splits each host:port with its port.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-hostport-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_group(logs, group))

    at_limit = _hostport_match(5)
    logs.put_transformer(logGroupIdentifier=group,
                         transformerConfig=[{"grok": {"match": at_limit}}])
    stored = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert stored == [{"grok": {"match": at_limit}}], (
        f"the five-use HOSTPORT transformer did not read back as written: {stored!r}"
    )

    got = _refusal(lambda: logs.put_transformer(
        logGroupIdentifier=group, transformerConfig=[{"grok": {"match": _hostport_match(6)}}]))
    assert got == ("InvalidParameterException",
                   "Pattern 'HOSTPORT' is used more than the allowed limit of 5 times"), (
        f"a sixth HOSTPORT use gave {got!r}"
    )

    kept = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert kept == stored, f"the refused put changed the stored transformer to {kept!r}"

    line = " -> ".join(f"{host}:{port}" for host, port in ENDPOINTS)
    out = logs.test_transformer(transformerConfig=kept, logEventMessages=[line])
    results = out["transformedLogs"]
    assert len(results) == 1, f"one event in, {len(results)} results out: {results!r}"
    fields = json.loads(results[0]["transformedEventMessage"])
    for i, (host, port) in enumerate(ENDPOINTS):
        assert fields.get(f"hop{i}") == f"{host}:{port}", (
            f"hop{i} captured {fields.get(f'hop{i}')!r}, expected {host}:{port!s}"
        )
    ports = fields.get("PORT")
    assert isinstance(ports, list) and sorted(ports) == sorted(p for _, p in ENDPOINTS), (
        f"the PORT capture held {ports!r}, expected the five ports {sorted(p for _, p in ENDPOINTS)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

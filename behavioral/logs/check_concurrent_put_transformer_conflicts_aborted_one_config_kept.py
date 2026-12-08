"""concurrent-put-transformer-conflicts-aborted-one-config-kept."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'concurrent-put-transformer-conflicts-aborted-one-config-kept'
GROUP = 'transformers'
SERVICES = ['logs']

_WRITERS = 8


def _config(label: str) -> list:
    """A two-processor pipeline whose added key names the writer."""
    return [{"parseJSON": {}}, {"addKeys": {"entries": [{"key": "writer", "value": label, "overwriteIfExists": False}]}}]


def _outcome(call) -> tuple:
    """("ok",) when ``call`` succeeds, else the refusal's (code, message, HTTP status)."""
    try:
        call()
    except ClientError as exc:
        err = exc.response["Error"]
        return (err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"])
    return ("ok",)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Concurrent PutTransformer calls on one log group either succeed or are refused with
    OperationAbortedException, and the stored transformer is exactly one successful writer's.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-xfrace-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": "transformer-race"})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))

    logs.put_transformer(logGroupIdentifier=group, transformerConfig=_config("seed"))
    seeded = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert seeded == _config("seed"), f"a single PutTransformer stored {seeded!r}, not the seed pipeline"

    labels = [f"w{i}" for i in range(_WRITERS)]
    with ThreadPoolExecutor(max_workers=_WRITERS) as pool:
        futures = {
            label: pool.submit(_outcome, lambda label=label: logs.put_transformer(
                logGroupIdentifier=group, transformerConfig=_config(label)))
            for label in labels
        }
        outcomes = {label: fut.result() for label, fut in futures.items()}

    winners = [label for label, got in outcomes.items() if got == ("ok",)]
    assert winners, f"none of {_WRITERS} concurrent PutTransformer calls succeeded: {outcomes!r}"
    for label, got in outcomes.items():
        if got != ("ok",):
            assert got == (
                "OperationAbortedException",
                "A conflicting operation is currently in progress against this resource. Please try again.",
                400,
            ), f"writer {label} was refused with {got!r}, not the documented concurrent-update conflict"

    stored = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert stored in [_config(label) for label in winners], (
        f"GetTransformer returned {stored!r}, which no successful writer ({winners!r}) sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

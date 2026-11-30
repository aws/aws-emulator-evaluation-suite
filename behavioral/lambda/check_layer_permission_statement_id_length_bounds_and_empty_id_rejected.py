"""layer-permission-statement-id-length-bounds-and-empty-id-rejected."""
from __future__ import annotations

import io
import json
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-permission-statement-id-length-bounds-and-empty-id-rejected"
GROUP = "layers"
SERVICES = ["lambda"]


def _layer_zip() -> bytes:
    """A layer of one small module, so the version exists to carry statements."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("python/statement_probe.py", 'MARK = "layer-permission-bounds"\n')
    return buf.getvalue()


_EMPTY_ID_CLAUSES = {
    "Value '' at 'statementId' failed to satisfy constraint: Member must have length greater than or equal to 1",
    "Value '' at 'statementId' failed to satisfy constraint: Member must satisfy regular expression pattern: "
    "([a-zA-Z0-9-_]+)",
}


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refused call; an accepted one fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message") or ""
    raise AssertionError(f"the call was expected to be refused, it returned {result!r}")


def _clauses(message: str, count: int) -> set[str]:
    """The ``; ``-separated clauses of an ``N validation errors detected: ...`` message, whose order
    AWS does not fix; the head is graded exactly."""
    head = f"{count} validation errors detected: "
    assert message.startswith(head), f"refusal message {message!r} does not start with {head!r}"
    return set(message[len(head):].split("; "))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AddLayerVersionPermission stores statement ids of 1 and 100 characters and refuses one of 101
    characters and an empty one with ValidationException, leaving the version policy holding only the
    two accepted statements; once the version is deleted its policy is not found."""
    lam = ctx.client("lambda")
    raw = ctx.client("lambda", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-behav-sidlen-")
    version = lam.publish_layer_version(
        LayerName=name, Description="sim2real statement id bounds", Content={"ZipFile": _layer_zip()}
    )["Version"]
    ctx.on_cleanup(lambda: lam.delete_layer_version(LayerName=name, VersionNumber=version))
    arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:layer:{name}:{version}"

    longest = "grant-" + "k" * 94
    for sid in ("g", longest):
        stored = json.loads(lam.add_layer_version_permission(
            LayerName=name, VersionNumber=version, StatementId=sid,
            Action="lambda:GetLayerVersion", Principal=ctx.account,
        )["Statement"])
        assert stored == {
            "Sid": sid, "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "lambda:GetLayerVersion", "Resource": arn,
        }, f"a {len(sid)}-character statement id was stored as {stored!r}"

    too_long = longest + "k"
    code, message = _refusal(lambda: raw.add_layer_version_permission(
        LayerName=name, VersionNumber=version, StatementId=too_long,
        Action="lambda:GetLayerVersion", Principal=ctx.account,
    ))
    assert (code, message) == ("ValidationException", (
        f"1 validation error detected: Value '{too_long}' at 'statementId' failed to satisfy "
        "constraint: Member must have length less than or equal to 100"
    )), f"a 101-character statement id answered {(code, message)!r}"

    code, message = _refusal(lambda: raw.add_layer_version_permission(
        LayerName=name, VersionNumber=version, StatementId="",
        Action="lambda:GetLayerVersion", Principal=ctx.account,
    ))
    assert code == "ValidationException", f"an empty statement id answered {code!r}: {message!r}"
    assert _clauses(message, 2) == _EMPTY_ID_CLAUSES, f"an empty statement id answered {message!r}"

    policy = json.loads(lam.get_layer_version_policy(LayerName=name, VersionNumber=version)["Policy"])
    assert sorted(s["Sid"] for s in policy["Statement"]) == sorted(["g", longest]), (
        f"the version policy holds {[s['Sid'] for s in policy['Statement']]!r}, expected the two accepted ids"
    )

    lam.delete_layer_version(LayerName=name, VersionNumber=version)
    code, message = _refusal(lambda: lam.get_layer_version_policy(LayerName=name, VersionNumber=version))
    assert (code, message) == ("ResourceNotFoundException", f"Layer version {arn} does not exist."), (
        f"the deleted version's policy answered {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

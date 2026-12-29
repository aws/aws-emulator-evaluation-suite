"""associate-volume-instance-id-length-bounds-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-volume-instance-id-length-bounds-rejected"
GROUP = "error-semantics"
SERVICES = ["workspaces-instances"]

_PATTERN_CLAUSE = (
    "Value at 'workspaceInstanceId' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: wsinst-[0-9a-zA-Z]{8,63}"
)
_SUFFIX_CHARS = "m4t9p2w7"


def _instance_id(length: int) -> str:
    """A syntactically plausible instance id of exactly ``length`` characters."""
    body = (_SUFFIX_CHARS * 10)[: length - len("wsinst-")]
    return "wsinst-" + body


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _length_refusal_messages(length_clause: str) -> tuple[str, str]:
    """Both orders in which the length and pattern violations may be listed."""
    head = "2 validation errors detected: "
    return (
        f"{head}{_PATTERN_CLAUSE}; {length_clause}",
        f"{head}{length_clause}; {_PATTERN_CLAUSE}",
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateVolume validates WorkspaceInstanceId to 15..70 characters before any lookup:
    ids of 15 and 70 characters reach the instance lookup and are not found, while 14 and 71
    are refused as invalid input, the length violation reported beside the pattern one.
    """
    wsi = ctx.client("workspaces-instances", config=Config(parameter_validation=False))
    volume_id = "vol-" + _SUFFIX_CHARS * 2
    device = "/dev/xvdk"

    def associate(instance_id: str):
        return lambda: wsi.associate_volume(
            WorkspaceInstanceId=instance_id, VolumeId=volume_id, Device=device
        )

    for length in (15, 70):
        instance_id = _instance_id(length)
        assert len(instance_id) == length, f"built an id of {len(instance_id)} chars, wanted {length}"
        got = _refusal(associate(instance_id))
        assert got == ("ResourceNotFoundException", "Workspace instance is not found"), (
            f"a {length}-character id, inside the length bounds, should pass validation and be "
            f"not found; got {got!r}"
        )

    bounds = {
        14: "Member must have length greater than or equal to 15",
        71: "Member must have length less than or equal to 70",
    }
    for length, constraint in bounds.items():
        instance_id = _instance_id(length)
        assert len(instance_id) == length, f"built an id of {len(instance_id)} chars, wanted {length}"
        code, message = _refusal(associate(instance_id))
        clause = f"Value at 'workspaceInstanceId' failed to satisfy constraint: {constraint}"
        assert code == "ValidationException", (
            f"a {length}-character id should be refused with ValidationException, got {code!r}: "
            f"{message!r}"
        )
        assert message in _length_refusal_messages(clause), (
            f"a {length}-character id was refused with {message!r}; expected the length clause "
            f"{clause!r} beside the pattern clause"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

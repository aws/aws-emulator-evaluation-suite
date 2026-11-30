"""delete-bucket-is-rejected-while-agent-script-versions-remain."""

from __future__ import annotations

import sys

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-bucket-is-rejected-while-agent-script-versions-remain"
GROUP = "negative-boundary"
SERVICES = ['s3']


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A versioned scripts bucket refuses DeleteBucket while any version remains: deleting current
    objects only lays delete markers, and only removing every version and marker lets it succeed."""
    s3 = ctx.client("s3")
    bucket = _scripts_bucket(ctx)
    _seed_scripts(ctx, bucket)
    for key in _SCRIPTS:
        s3.delete_object(Bucket=bucket, Key=key)
    current = s3.list_objects_v2(Bucket=bucket).get("KeyCount")
    assert current == 0, f"after deleting every key the bucket still lists {current!r} current objects"
    code, message = _error(lambda: s3.delete_bucket(Bucket=bucket))
    assert code == "BucketNotEmpty", f"deleting a bucket holding versions returned {code!r}: {message!r}"
    assert message == (
        "The bucket you tried to delete is not empty. You must delete all versions in the bucket."
    ), f"deleting a bucket holding versions returned BucketNotEmpty with message {message!r}"
    left = _versions(ctx, bucket)
    assert len(left) == 2 * len(_SCRIPTS), f"expected a version and a delete marker per script, got {left!r}"
    assert _empty_bucket(ctx, bucket) == 0, "emptying every version left something behind"
    s3.delete_bucket(Bucket=bucket)
    code, message = _error(lambda: s3.list_object_versions(Bucket=bucket))
    assert (code, message) == ("NoSuchBucket", "The specified bucket does not exist"), (
        f"the emptied bucket was not deleted: listing returned {code!r}: {message!r}"
    )


#: The stack pins flint-agent-scripts-<account>; the bucket name is minted from ctx.unique_name.
_PREFIX = "sim2real-flint-"


def _name(ctx, kind: str) -> str:
    return ctx.unique_name(f"{_PREFIX}{kind}-")


def _error(fn) -> tuple:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


#: assets/agent-scripts/, byte for byte - what the stack's s3deploy.BucketDeployment uploads.
_SCRIPTS = {
    'flint-agent-persistent.sh': '#!/bin/bash\n# Persistent Flint Agent - Intermediate version with connection maintenance\n\nWEBSOCKET_URL="PLACEHOLDER_WEBSOCKET_ENDPOINT"\nDEPLOYMENT_ID="test-deployment-001"\nHOSTNAME=$(hostname)\nIP_ADDRESS=$(hostname -I | awk \'{print $1}\')\nAGENT_VERSION="9.0.0"\n\necho "Starting Flint Agent (Persistent Version)"\necho "WebSocket URL: $WEBSOCKET_URL"\necho "Hostname: $HOSTNAME"\necho "IP: $IP_ADDRESS"\n\nwhile true; do\n    echo "$(date): Connecting to WebSocket..."\n    \n    {\n        # Send registration\n        echo \'{"action":"agent_connected","deploymentId":"\'$DEPLOYMENT_ID\'","hostname":"\'$HOSTNAME\'","ip":"\'$IP_ADDRESS\'","agentVersion":"\'$AGENT_VERSION\'","token":"test-token-123"}\'\n        \n        # Keep connection alive with periodic pings\n        while true; do\n            sleep 10\n            echo \'{"action":"ping","timestamp":\'$(date +%s%3N)\'}\'\n        done\n    } | websocat "$WEBSOCKET_URL" 2>&1 | while read -r line; do\n        echo "$(date): $line"\n    done\n    \n    echo "$(date): Connection closed, reconnecting in 5s..."\n    sleep 5\ndone\n',
    'flint-agent-professional.sh': '#!/bin/bash\n# Professional Flint Agent - Maintains persistent connection with proper heartbeat\n\nWEBSOCKET_URL="PLACEHOLDER_WEBSOCKET_ENDPOINT"\nDEPLOYMENT_ID="test-deployment-001"\nHOSTNAME=$(hostname)\nIP_ADDRESS=$(hostname -I | awk \'{print $1}\')\nAGENT_VERSION="9.0.0"\nHEARTBEAT_INTERVAL=30\nRECONNECT_DELAY=5\n\necho "Starting Flint Agent (Professional Version)"\necho "WebSocket URL: $WEBSOCKET_URL"\necho "Hostname: $HOSTNAME"\necho "IP: $IP_ADDRESS"\necho "Heartbeat interval: ${HEARTBEAT_INTERVAL}s"\n\n# Named pipes for bidirectional communication\nPIPE_IN="/tmp/ws_in_$$"\nPIPE_OUT="/tmp/ws_out_$$"\nmkfifo "$PIPE_IN" "$PIPE_OUT"\n\ncleanup() {\n    echo "$(date): Cleaning up..."\n    rm -f "$PIPE_IN" "$PIPE_OUT"\n    kill $(jobs -p) 2>/dev/null\n    exit 0\n}\n\ntrap cleanup SIGINT SIGTERM EXIT\n\nconnect_websocket() {\n    echo "$(date): Establishing WebSocket connection..."\n    \n    # Start websocat in background\n    websocat "$WEBSOCKET_URL" < "$PIPE_IN" > "$PIPE_OUT" 2>&1 &\n    WS_PID=$!\n    \n    # Wait a moment for connection to establish\n    sleep 2\n    \n    if ! kill -0 $WS_PID 2>/dev/null; then\n        echo "$(date): Failed to establish connection"\n        return 1\n    fi\n    \n    # Send registration\n    echo "$(date): Sending registration..."\n    echo \'{"action":"agent_connected","deploymentId":"\'$DEPLOYMENT_ID\'","hostname":"\'$HOSTNAME\'","ip":"\'$IP_ADDRESS\'","agentVersion":"\'$AGENT_VERSION\'","token":"test-token-123"}\' > "$PIPE_IN"\n    \n    return 0\n}\n\nsend_heartbeat() {\n    while true; do\n        sleep $HEARTBEAT_INTERVAL\n        if kill -0 $WS_PID 2>/dev/null; then\n            echo "$(date): Sending heartbeat..."\n            echo \'{"action":"heartbeat","timestamp":\'$(date +%s%3N)\'}\' > "$PIPE_IN"\n        else\n            echo "$(date): WebSocket process died, breaking heartbeat loop"\n            break\n        fi\n    done\n}\n\nread_messages() {\n    while read -r line; do\n        echo "$(date): Received: $line"\n        \n        # Parse message type\n        if echo "$line" | grep -q \'"type":"registration_success"\'; then\n            echo "$(date): Registration successful!"\n        elif echo "$line" | grep -q \'"type":"heartbeat_ack"\'; then\n            echo "$(date): Heartbeat acknowledged"\n        fi\n    done < "$PIPE_OUT"\n    \n    echo "$(date): Message reader exited"\n}\n\n# Main connection loop\nwhile true; do\n    if connect_websocket; then\n        echo "$(date): Connected successfully"\n        \n        # Start heartbeat sender in background\n        send_heartbeat &\n        HEARTBEAT_PID=$!\n        \n        # Read messages (blocks until connection closes)\n        read_messages\n        \n        # Connection closed, cleanup\n        kill $HEARTBEAT_PID 2>/dev/null\n        kill $WS_PID 2>/dev/null\n        wait $WS_PID 2>/dev/null\n    fi\n    \n    echo "$(date): Connection lost, reconnecting in ${RECONNECT_DELAY}s..."\n    sleep $RECONNECT_DELAY\ndone\n',
    'flint-agent.sh': '#!/bin/bash\n# Flint Agent v1 - Reconnects every 5 seconds\n\nWEBSOCKET_URL="PLACEHOLDER_WEBSOCKET_ENDPOINT"\nDEPLOYMENT_ID="test-deployment-001"\nHOSTNAME=$(hostname)\nIP_ADDRESS=$(hostname -I | awk \'{print $1}\')\nAGENT_VERSION="9.0.0"\n\necho "Starting Flint Agent (Simple Version)"\necho "WebSocket URL: $WEBSOCKET_URL"\necho "Hostname: $HOSTNAME"\necho "IP: $IP_ADDRESS"\n\nwhile true; do\n    echo "$(date): Connecting to WebSocket..."\n    \n    # Send registration and ping\n    {\n        echo \'{"action":"agent_connected","deploymentId":"\'$DEPLOYMENT_ID\'","hostname":"\'$HOSTNAME\'","ip":"\'$IP_ADDRESS\'","agentVersion":"\'$AGENT_VERSION\'","token":"test-token-123"}\'\n        sleep 1\n        echo \'{"action":"ping","timestamp":\'$(date +%s%3N)\'}\'\n        sleep 1\n    } | websocat "$WEBSOCKET_URL" 2>&1 | while read -r line; do\n        echo "$(date): $line"\n    done\n    \n    echo "$(date): Connection completed normally"\n    sleep 5\ndone\n',
}


def _scripts_bucket(ctx) -> str:
    """The stack's AgentScriptsBucket: versioned, named from ctx.unique_name (the scenario pins the account)."""
    s3 = ctx.client("s3")
    bucket = _name(ctx, "scripts")
    kw = {"Bucket": bucket}
    # us-east-1 is S3's default location and rejects an explicit LocationConstraint naming
    # itself, so it is the one region that must omit it.
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(lambda: _drop_bucket(ctx, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
        {"Key": "sim2real:managed", "Value": "true"}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _seed_scripts(ctx, bucket: str) -> None:
    s3 = ctx.client("s3")
    for key, body in _SCRIPTS.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body.encode("utf-8"))


def _versions(ctx, bucket: str) -> list[tuple[str, str]]:
    """(key, version id) for every version and delete marker, paginated."""
    out: list[tuple[str, str]] = []
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
            out.append((v["Key"], v["VersionId"]))
    return sorted(out)


def _empty_bucket(ctx, bucket: str) -> int:
    """Delete every version and delete marker; return how many remain. A failure other than an
    already-deleted bucket raises (in teardown, into cleanup_detail)."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        return len(_versions(ctx, bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


def _drop_bucket(ctx, bucket: str) -> None:
    left = _empty_bucket(ctx, bucket)
    if left != 0:
        raise RuntimeError(f"bucket {bucket} still holds {left} versions; delete skipped")
    try:
        ctx.client("s3").delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

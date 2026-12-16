"""Protocol-only HTTP response fixture. No Ruby, network, tokens, or keys."""
import json

frames = {
    "initial": {
        "status": 202,
        "headers": {
            "location": "/waiting/resource",
            "retry-after": "5",
            "cache-control": "no-store",
            "content-type": "application/json",
        },
        "body": {"status": "pending"},
    },
    "backoff": {"status": 429, "headers": {"Retry-After": "12"}, "body": None},
    "terminal": {"status": 202, "headers": {}, "body": {"preview": "ready"}},
}
print(json.dumps(frames, indent=2, ensure_ascii=False))

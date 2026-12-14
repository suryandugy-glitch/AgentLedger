import hashlib
import os
import tempfile
from pathlib import Path


class Workspace:
    def __init__(self, root: Path, snapshots: Path):
        self.root = root.resolve()
        self.snapshots = snapshots.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.snapshots.mkdir(parents=True, exist_ok=True)

    def resolve(self, relative_path: str) -> Path:
        path = (self.root / relative_path).resolve()
        if path == self.root or self.root not in path.parents:
            raise ValueError("path must resolve to a file inside the agent workspace")
        return path

    @staticmethod
    def digest(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def write(self, relative_path: str, content: str, snapshot_id: str) -> dict:
        target = self.resolve(relative_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        existed_before = target.is_file()
        previous = target.read_bytes() if existed_before else None
        data = content.encode("utf-8")
        stored_path = None
        if previous is not None:
            stored_path = self.snapshots / f"{snapshot_id}.bak"
            stored_path.write_bytes(previous)
            os.chmod(stored_path, 0o600)
        fd, temporary = tempfile.mkstemp(prefix=".agentledger-", dir=target.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        return {
            "target_path": str(target),
            "existed_before": existed_before,
            "previous_digest": self.digest(previous) if previous is not None else None,
            "after_digest": self.digest(data),
            "stored_path": str(stored_path) if stored_path else None,
        }

    def restore(self, snapshot: dict) -> None:
        target = self.resolve(snapshot["relative_path"])
        if snapshot["existed_before"]:
            backup = Path(snapshot["stored_path"])
            if backup.parent != self.snapshots or not backup.is_file():
                raise ValueError("snapshot is missing or outside the snapshot store")
            data = backup.read_bytes()
            target.parent.mkdir(parents=True, exist_ok=True)
            fd, temporary = tempfile.mkstemp(prefix=".agentledger-rollback-", dir=target.parent)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, target)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)
        else:
            target.unlink(missing_ok=True)

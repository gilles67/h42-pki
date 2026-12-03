"""Exclusive lock of `h42pki serve` on its database (ADR-0023).

``h42pki serve`` holds an exclusive ``flock`` on ``<database folder>/<name>.lock``
(``/data/h42pki.lock`` in the image) for its whole life. ``restore``, ``passphrase change`` and
``db upgrade`` take the same lock, so they refuse to run while the server does, even from another
container sharing the volume (same kernel). The lock goes with the process: nothing to clean
after a crash. The file only holds the PID of the holder, for information.
"""

import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import TracebackType

from h42pki.errors import ServerRunning
from h42pki.services.backup import database_file

if sys.platform == "win32":  # pragma: no cover - Windows development only
    import msvcrt

    def _try_lock(fd: int) -> bool:
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError:
            return False
        return True

else:
    import fcntl

    def _try_lock(fd: int) -> bool:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return True


def lock_path(database: Path) -> Path:
    return database.with_suffix(".lock")


class ServerLock:
    """The lock of one database file; ``acquire`` never waits."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._fd: int | None = None

    def acquire(self) -> bool:
        if self._fd is not None:
            return True
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        if not _try_lock(fd):
            os.close(fd)
            return False
        os.ftruncate(fd, 0)
        os.write(fd, f"{os.getpid()}\n".encode())
        self._fd = fd
        return True

    def release(self) -> None:
        if self._fd is not None:
            os.close(self._fd)  # releases the lock; the file stays (another holder may use it)
            self._fd = None

    def __enter__(self) -> "ServerLock":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.release()


SERVING_MESSAGE = "another `h42pki serve` uses this database (lock {path})"
STOPPED_MESSAGE = (
    "the server is running (lock {path}): stop the container, then run the command in a new one "
    "on the same volume, for example `podman run --rm -v VOLUME:/data "
    "--secret h42_pki_ca_passphrase IMAGE h42pki {command}`"
)


def lock_for(database_url: str) -> ServerLock | None:
    """The lock of a file database; None in memory (tests)."""
    database = database_file(database_url)
    return ServerLock(lock_path(database)) if database is not None else None


@contextmanager
def server_stopped(database_url: str, command: str) -> Iterator[None]:
    """Hold the lock while a command that needs the server stopped runs."""
    lock = lock_for(database_url)
    if lock is None:
        yield
        return
    if not lock.acquire():
        raise ServerRunning(STOPPED_MESSAGE.format(path=lock.path, command=command))
    with lock:
        yield

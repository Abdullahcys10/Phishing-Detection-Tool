"""Stage evaluation output in folders that keep the parent folder's permissions."""

from contextlib import contextmanager
from pathlib import Path
import shutil
from uuid import uuid4


@contextmanager
def staging_directory(parent):
    # On Windows, TemporaryDirectory restricts access to the account that created it, and files
    # keep that restriction when moved. A plain folder inherits the parent's permissions.
    path = Path(parent) / f".staging-{uuid4().hex}"
    path.mkdir()
    try:
        yield path
    finally:
        shutil.rmtree(path)

from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import pytest

from output_utils import staging_directory


def test_staging_folder_is_removed_after_success_or_failure():
    with TemporaryDirectory() as parent:
        with staging_directory(parent) as stage:
            (stage / "run").mkdir()
            (stage / "run").rename(Path(parent) / "final")
        with pytest.raises(RuntimeError), staging_directory(parent):
            raise RuntimeError
        assert [path.name for path in Path(parent).iterdir()] == ["final"]


def _permissions(path):
    output = subprocess.run(["icacls", str(path)], capture_output=True, text=True, check=True).stdout
    return [line.strip() for line in output.replace(str(path), "").splitlines()]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows permissions")
def test_moved_results_keep_the_parent_folder_permissions():
    with TemporaryDirectory() as parent:
        # Give this temporary parent an extra inheritable entry (local Users, read access).
        subprocess.run(["icacls", parent, "/grant", "*S-1-5-32-545:(OI)(CI)(R)"], capture_output=True, check=True)
        with staging_directory(parent) as stage:
            (stage / "run").mkdir()
            (stage / "run").rename(Path(parent) / "final")
        (Path(parent) / "plain").mkdir()
        assert _permissions(Path(parent) / "final") == _permissions(Path(parent) / "plain")

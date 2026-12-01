"""Guardrail: production must install exactly what uv.lock pins.

`uv pip install -e .` resolves fresh from the pyproject ranges at every build, and
`uv run` re-syncs at startup with whatever uv the image ships, so the dependency
set that was audited (uv.lock) is not what runs. The build must install from the
lock with hash-checked installers, fail if the lock is stale, and the server must
run from that environment.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RENDER_YAML = (ROOT / "render.yaml").read_text()
INSTALL_SCRIPT = (ROOT / "scripts" / "install_deps.sh").read_text()
BOOTSTRAP = (ROOT / "scripts" / "bootstrap-requirements.txt").read_text()


def _command(key: str) -> str:
    for line in RENDER_YAML.splitlines():
        if line.strip().startswith(f"{key}:"):
            return line.split(":", 1)[1].strip()
    raise AssertionError(f"{key} not found in render.yaml")


def test_build_runs_the_install_script():
    assert _command("buildCommand") == "./scripts/install_deps.sh"


def test_build_installs_from_lockfile_and_fails_if_stale():
    assert "uv sync --locked" in INSTALL_SCRIPT
    assert "--no-dev" in INSTALL_SCRIPT


def test_build_never_resolves_from_pyproject_ranges():
    assert "pip install -e" not in INSTALL_SCRIPT
    assert "pip install -e" not in _command("buildCommand")


def test_installers_are_hash_checked_before_use():
    assert "--require-hashes" in INSTALL_SCRIPT
    assert "-r scripts/bootstrap-requirements.txt" in INSTALL_SCRIPT
    # Render's image ships its own uv; only the hash-checked one may run.
    assert "python -m uv sync" in INSTALL_SCRIPT


def test_bootstrap_pins_pip_and_uv_exactly_with_hashes():
    for name in ("pip", "uv"):
        version, rest = BOOTSTRAP.split(f"\n{name}==", 1)[1].split("\n", 1)
        assert version.rstrip(" \\")[0].isdigit(), version
        assert "--hash=sha256:" in rest.split("==", 1)[0]


def test_start_runs_from_the_locked_environment_without_resyncing():
    start = _command("startCommand")
    assert start.startswith(".venv/bin/python -m interceptor.server"), start
    assert "uv run" not in start


def test_python_version_comes_only_from_the_repo():
    # PYTHON_VERSION on the service overrides .python-version on Render.
    assert "key: PYTHON_VERSION" not in RENDER_YAML
    assert (ROOT / ".python-version").read_text().strip().count(".") == 2

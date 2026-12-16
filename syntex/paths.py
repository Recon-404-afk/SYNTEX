"""Project assets and local runtime files, independent of the working directory."""

from pathlib import Path


PACKAGE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_DIR.parent
INSTANCE_DIR = PROJECT_ROOT / "instance"


def asset_dir(name):
    packaged_dir = PACKAGE_DIR / name
    return packaged_dir if packaged_dir.is_dir() else PROJECT_ROOT / name


def instance_file(name):
    path = INSTANCE_DIR / name
    legacy = PROJECT_ROOT / name
    return legacy if legacy.is_file() and not path.exists() else path


def prepare_instance_dir(path):
    if path.parent == INSTANCE_DIR:
        INSTANCE_DIR.mkdir(exist_ok=True)

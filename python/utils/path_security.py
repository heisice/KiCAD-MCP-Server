"""Path confinement helpers to blunt LLM-driven path traversal.

This is a local desktop tool whose legitimate workspace is the user's own
filesystem, so a hard allowlist would break normal use (projects live
anywhere the user puts them). Instead we resolve every tool-supplied path
and reject the handful of locations that a prompt-injection attack would
target — system directories and sensitive dotfiles/credentials — while
leaving ordinary project paths untouched.
"""

import os
from pathlib import Path

__all__ = ["UnsafePathError", "safe_path"]

# Sensitive files/dirs that must never be a read/write target via a tool
# parameter, even inside the user's home directory. Matched against any
# component of the resolved path.
_DENY_NAMES = frozenset(
    {
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".docker",
        ".bashrc",
        ".zshrc",
        ".profile",
        ".bash_profile",
        ".zprofile",
        ".zshenv",
        "authorized_keys",
        "id_rsa",
        "id_ed25519",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
    }
)

# System locations that are never a valid target for generated files.
_DENY_DIR_PREFIXES = (
    "/etc",
    "/private/etc",
    "/System",
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/Library/LaunchDaemons",
    "/Library/LaunchAgents",
)


class UnsafePathError(ValueError):
    """Raised when a tool-supplied path targets a protected location."""


def safe_path(path: object, *, must_exist: bool = False) -> str:
    """Resolve ``path`` and reject protected locations.

    Returns the absolute, symlink-resolved path as a string. Raises
    ``UnsafePathError`` when the path is empty, escapes into a protected
    system directory, or names a sensitive credential file/dir.
    """
    if not path:
        raise UnsafePathError("empty path")

    resolved = Path(os.path.abspath(os.path.expanduser(str(path)))).resolve()
    resolved_str = str(resolved)

    for prefix in _DENY_DIR_PREFIXES:
        if resolved_str == prefix or resolved_str.startswith(prefix + os.sep):
            raise UnsafePathError(f"path targets a protected system location: {resolved_str}")

    if _DENY_NAMES.intersection(resolved.parts):
        raise UnsafePathError(f"path targets a protected sensitive location: {resolved_str}")

    if must_exist and not resolved.exists():
        raise UnsafePathError(f"path does not exist: {resolved_str}")

    return resolved_str

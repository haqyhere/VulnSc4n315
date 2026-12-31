"""Workspace Path Jail & Anti-Symlink Traversal Guard (SEC-09 & SEC-10).

Guarantees:
- Only reads static text files strictly inside the resolved workspace root.
- Rejects and logs any symlink pointing outside the workspace root.
- Skips binary files, files > 1 MB, and heavy vendor/VCS directories.
- NEVER executes, imports, or evaluates any code from the scanned repository.
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path

MAX_SOURCE_FILE_BYTES = 1 * 1024 * 1024  # 1 MB hard cap
MAX_FILES_PER_SCAN = 2500

DEFAULT_IGNORED_DIRS = {
    ".git", ".svn", ".hg", "node_modules", "venv", ".venv", "env",
    "__pycache__", ".pytest_cache", ".mypy_cache", "vendor",
    "dist", "build", ".next", ".nuxt", "coverage", ".idea", ".vscode",
    "target", "out",
}


class WorkspaceJailError(Exception):
    """Raised when a target workspace path is invalid or unsafe."""


@dataclass
class SafeSourceFile:
    abs_path: Path
    rel_path: str
    content: str
    size_bytes: int


@dataclass
class WalkSummary:
    root: Path
    files: list[SafeSourceFile] = field(default_factory=list)
    skipped_symlinks: list[str] = field(default_factory=list)
    skipped_large_files: int = 0
    skipped_binary_files: int = 0
    skipped_ignored_files: int = 0
    skipped_ignored_dirs: int = 0
    skipped_default_ignored_dirs: int = 0
    skipped_max_files: int = 0
    respect_gitignore: bool = False
    ignore_file_used: str | None = None

    @property
    def skipped_files_total(self) -> int:
        return (
            len(self.skipped_symlinks)
            + self.skipped_large_files
            + self.skipped_binary_files
            + self.skipped_ignored_files
            + self.skipped_max_files
        )


def _load_ignore_patterns(path: Path) -> list[str]:
    patterns: list[str] = []
    if path.exists() and path.is_file():
        try:
            for ln in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = ln.strip()
                if s and not s.startswith("#") and not s.startswith("!"):
                    patterns.append(s.rstrip("/"))
        except OSError:
            pass
    return patterns


def _matches_ignore(rel_path: str, name: str, patterns: list[str]) -> bool:
    for pat in patterns:
        if fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_path, pat):
            return True
    return False


def walk_workspace_safely(
    workspace_path: str,
    max_files: int = MAX_FILES_PER_SCAN,
    respect_gitignore: bool = False,
    ignore_file: str | None = None,
) -> WalkSummary:
    """Walk a local workspace enforcing realpath jail, symlink rejection, and size/binary guards.

    By default scans all files (does NOT honor target repo .gitignore, preventing malicious
    or accidental .gitignore rules from hiding vulnerable files). Pass respect_gitignore=True
    or an explicit user-selected ignore_file (e.g. .vs315ignore) to opt in to filtering.
    """
    raw = workspace_path.strip()
    if not raw:
        raise WorkspaceJailError("Path direktori proyek tidak boleh kosong.")

    root = Path(raw).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise WorkspaceJailError(f"Direktori proyek tidak ditemukan: {raw}")

    # Refuse scanning root filesystem directly to prevent accidental full-disk reads
    if root == Path("/") or len(root.parts) <= 2 and str(root) in {"/etc", "/proc", "/sys", "/dev", "/var", "/usr"}:
        raise WorkspaceJailError(f"Pemindaian direktori sistem '{root}' ditolak demi keselamatan.")

    ignore_patterns: list[str] = []
    ignore_file_used: str | None = None
    if respect_gitignore:
        ignore_patterns.extend(_load_ignore_patterns(root / ".gitignore"))
    if ignore_file:
        ig_path = Path(ignore_file).expanduser()
        if not ig_path.is_absolute():
            ig_path = (root / ig_path).resolve()
        else:
            ig_path = ig_path.resolve()
        if not ig_path.exists() or not ig_path.is_file():
            raise WorkspaceJailError(f"Berkas abaikan tidak ditemukan: {ignore_file}")
        ignore_patterns.extend(_load_ignore_patterns(ig_path))
        ignore_file_used = str(ig_path)

    summary = WalkSummary(
        root=root,
        respect_gitignore=respect_gitignore,
        ignore_file_used=ignore_file_used,
    )
    root_str = str(root)

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        cur_dir = Path(dirpath)
        # Filter ignored dirs & block directory symlinks escaping jail
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in DEFAULT_IGNORED_DIRS:
                summary.skipped_default_ignored_dirs += 1
                continue
            full_d = cur_dir / d
            if full_d.is_symlink():
                try:
                    real_d = str(full_d.resolve(strict=True))
                except OSError:
                    summary.skipped_symlinks.append(str(full_d.relative_to(root)))
                    continue
                if not (real_d == root_str or real_d.startswith(root_str + os.sep)):
                    summary.skipped_symlinks.append(str(full_d.relative_to(root)))
                    continue
            rel_d = str(full_d.relative_to(root)).replace("\\", "/")
            if ignore_patterns and _matches_ignore(rel_d, d, ignore_patterns):
                summary.skipped_ignored_dirs += 1
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if len(summary.files) >= max_files:
                summary.skipped_max_files += 1
                continue
            fpath = cur_dir / fname
            rel_path = str(fpath.relative_to(root)).replace("\\", "/")

            # SEC-09: Reject symlinks escaping workspace jail
            try:
                real_f = fpath.resolve(strict=True)
            except OSError:
                summary.skipped_symlinks.append(rel_path)
                continue

            real_f_str = str(real_f)
            if not (real_f_str == root_str or real_f_str.startswith(root_str + os.sep)):
                summary.skipped_symlinks.append(rel_path)
                continue

            if fpath.is_symlink():
                # Even intra-repo symlinks are skipped to avoid duplicate/loop traversal
                summary.skipped_symlinks.append(rel_path)
                continue

            if ignore_patterns and _matches_ignore(rel_path, fname, ignore_patterns):
                summary.skipped_ignored_files += 1
                continue

            try:
                st = real_f.stat()
            except OSError:
                continue

            if st.st_size > MAX_SOURCE_FILE_BYTES:
                summary.skipped_large_files += 1
                continue

            try:
                raw_bytes = real_f.read_bytes()
            except OSError:
                continue

            # Binary guard (null byte check)
            if b"\x00" in raw_bytes[:8192]:
                summary.skipped_binary_files += 1
                continue

            text = raw_bytes.decode("utf-8", errors="replace")
            summary.files.append(
                SafeSourceFile(
                    abs_path=real_f,
                    rel_path=rel_path,
                    content=text,
                    size_bytes=st.st_size,
                )
            )

    return summary

"""Build and verify RustNote release archives with only the Python standard library."""

import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"
DESKTOP = ROOT / "crates" / "rustnote-desktop"
NOTICE_FILES = (
    DESKTOP / "fonts" / "OFL.txt",
    DESKTOP / "vendor" / "egui-winit" / "LICENSE-MIT",
    DESKTOP / "vendor" / "egui-winit" / "LICENSE-APACHE",
)
ARTIFACTS = (
    "RustNote.exe",
    "RustNote-macos-universal.zip",
    "RustNote-linux-x86_64.tar.gz",
    "sourcecode.zip",
    "THIRD_PARTY_NOTICES.txt",
)


def run(*args: str, output: bool = False) -> str:
    result = subprocess.run(args, cwd=ROOT, check=True, capture_output=output, text=output)
    return result.stdout if output else ""


def tracked_paths(ref: str) -> list[str]:
    raw = subprocess.run(
        ["git", "ls-tree", "-r", "--name-only", "-z", ref],
        cwd=ROOT, check=True, capture_output=True,
    ).stdout
    return [os.fsdecode(part) for part in raw.split(b"\0") if part]


def is_private(path: str) -> bool:
    parts = [part.lower() for part in PurePosixPath(path).parts]
    name = parts[-1]
    private_dirs = {".codex", ".agents", ".agent", ".cursor", ".aider", ".claude", ".gemini",
                    "node_modules", "target", "dist", "cache", ".cache", "notes", "user-data",
                    "__pycache__", ".wrangler", "prompts", "agents", "instructions"}
    private_names = {"agents.md", "claude.md", "gemini.md", "codex.md", "skill.md",
                     ".cursorrules", "copilot-instructions.md", ".dev.vars", "id_rsa", "id_ed25519",
                     "wrangler.operator.jsonc"}
    private_suffixes = (".pem", ".key", ".p12", ".pfx", ".db", ".sqlite", ".sqlite3",
                        ".rnote", ".rustnote", ".bak", ".tmp", ".log", ".pyc",
                        ".prompt.md", ".instructions.md", ".agent.md", ".review.md")
    return (any(part in private_dirs for part in parts[:-1])
            or any(part.startswith(".review-") for part in parts)
            or name in private_names
            or name == ".env" or name.startswith(".env.")
            or name.startswith(".dev.vars.")
            or name.endswith(private_suffixes)
            or name.endswith("~"))


def preflight(ref: str) -> None:
    paths = tracked_paths(ref)
    forbidden = [path for path in paths if is_private(path)]
    if forbidden:
        raise SystemExit("Ref contains files prohibited from source archives:\n" + "\n".join(forbidden))
    if not paths:
        raise SystemExit(f"Ref {ref!r} contains no files")
    print(f"Source manifest accepted: {len(paths)} tracked files at {ref}")


def source(ref: str, output: Path) -> None:
    if not re.fullmatch(r"v\d+\.\d+\.\d+", ref):
        raise SystemExit("Source archive requires an exact vMAJOR.MINOR.PATCH tag")
    preflight(ref)
    output.parent.mkdir(parents=True, exist_ok=True)
    run("git", "archive", "--format=zip", f"--output={output.resolve()}", ref)
    with zipfile.ZipFile(output) as archive:
        paths = sorted(member.filename for member in archive.infolist() if not member.is_dir())
        if paths != sorted(tracked_paths(ref)) or archive.testzip() is not None:
            raise SystemExit("Source ZIP does not match the reviewed Git tree")
    print(output)


def windows(binary: Path, output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(binary, output)
    print(output)


def notices(output: Path) -> None:
    sections = []
    for path in NOTICE_FILES:
        name = "Noto Sans font" if path.name == "OFL.txt" else f"egui-winit {path.name}"
        sections.append(f"{name}\n{'=' * len(name)}\n\n{path.read_text(encoding='utf-8').strip()}")
    output.write_text("\n\n".join(sections) + "\n", encoding="utf-8")


def linux(binary: Path, output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary) / "RustNote"
        directory.mkdir()
        shutil.copy2(binary, directory / "rustnote")
        (directory / "rustnote").chmod(0o755)
        shutil.copy2(ASSETS / "rustnote.png", directory / "rustnote.png")
        shutil.copy2(ASSETS / "rustnote.desktop", directory / "rustnote.desktop")
        notices(directory / "THIRD_PARTY_NOTICES.txt")

        def normalize(info: tarfile.TarInfo) -> tarfile.TarInfo:
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mode = 0o755 if info.isdir() or info.name == "RustNote/rustnote" else 0o644
            return info

        with tarfile.open(output, "w:gz") as archive:
            archive.add(directory, arcname="RustNote", filter=normalize)
    print(output)


def macos(binary: Path, output: Path, version: str) -> None:
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise SystemExit("macOS bundle version must be MAJOR.MINOR.PATCH")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as temporary:
        app = Path(temporary) / "RustNote.app"
        executable = app / "Contents" / "MacOS" / "RustNote"
        executable.parent.mkdir(parents=True)
        shutil.copy2(binary, executable)
        executable.chmod(0o755)
        resources = app / "Contents" / "Resources"
        resources.mkdir()
        shutil.copy2(ASSETS / "rustnote.icns", resources / "RustNote.icns")
        notices(resources / "THIRD_PARTY_NOTICES.txt")
        info = {
            "CFBundleName": "RustNote",
            "CFBundleDisplayName": "RustNote",
            "CFBundleIdentifier": "com.dattrong0512.rustnote",
            "CFBundleVersion": version,
            "CFBundleShortVersionString": version,
            "CFBundleExecutable": "RustNote",
            "CFBundleIconFile": "RustNote",
            "CFBundlePackageType": "APPL",
            "LSApplicationCategoryType": "public.app-category.productivity",
            "NSHighResolutionCapable": True,
        }
        with (app / "Contents" / "Info.plist").open("wb") as file:
            plistlib.dump(info, file)
        # Ad hoc signing seals the universal bundle; it is not Apple notarization.
        run("codesign", "--force", "--deep", "--sign", "-", str(app))
        run("codesign", "--verify", "--deep", "--strict", str(app))
        run("ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", str(app), str(output.resolve()))
    print(output)


def checksums(directory: Path) -> None:
    notices(directory / "THIRD_PARTY_NOTICES.txt")
    missing = [name for name in ARTIFACTS if not (directory / name).is_file()]
    if missing:
        raise SystemExit("Missing release files: " + ", ".join(missing))
    lines = []
    for name in ARTIFACTS:
        with (directory / name).open("rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
        lines.append(f"{digest}  {name}")
    (directory / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="ascii")
    print(directory / "SHA256SUMS")


def main() -> None:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("preflight")
    check.add_argument("ref")
    archive = commands.add_parser("source")
    archive.add_argument("ref")
    archive.add_argument("output", type=Path)
    for name in ("windows", "linux", "macos"):
        command = commands.add_parser(name)
        command.add_argument("binary", type=Path)
        command.add_argument("output", type=Path)
        if name == "macos":
            command.add_argument("version")
    sums = commands.add_parser("checksums")
    sums.add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.command == "preflight":
        preflight(args.ref)
    elif args.command == "source":
        source(args.ref, args.output)
    elif args.command == "windows":
        windows(args.binary, args.output)
    elif args.command == "linux":
        linux(args.binary, args.output)
    elif args.command == "macos":
        macos(args.binary, args.output, args.version)
    elif args.command == "checksums":
        checksums(args.directory)


if __name__ == "__main__":
    main()

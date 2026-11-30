"""Versioned firmware observations, without vulnerability or runtime decisions."""

from dataclasses import asdict, dataclass, field
import hashlib
from pathlib import Path
from typing import Protocol

from tools.progress import emit_progress

from .formats import identify_binary
from .inspection import inspect_input
from .extraction import extract_firmware, rootfs_candidates
from .inventory import inventory_tree
from .layout import inspect_layout


class FirmwareTransform(Protocol):
    """Explicit opt-in preprocessing (for future vendor decryption providers).

    Providers must preserve source and return a file inside destination.
    No implementation is registered or selected automatically.
    """

    name: str

    def transform(self, source: Path, destination: Path) -> Path: ...


@dataclass
class FirmwareAnalysisResult:
    source: str
    schema_version: int = 1
    state: str = "INSPECTED"
    sha256: str | None = None
    observation: dict = field(default_factory=dict)
    layout: dict = field(default_factory=dict)
    inventory: dict = field(default_factory=dict)
    extraction_directory: str | None = None
    rootfs_candidates: list[str] = field(default_factory=list)
    tool_results: list[dict] = field(default_factory=list)
    transformations: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=lambda: [
        "Filesystem candidates are heuristic, not runtime compatibility guarantees.",
        "Encryption detection and decryption are not implemented by default.",
    ])

    def to_dict(self) -> dict:
        return asdict(self)


def file_digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def analyze(source: Path, destination: Path | None = None,
            transform: FirmwareTransform | None = None) -> FirmwareAnalysisResult:
    """Inspect by default; extract only into an explicit fresh directory."""
    source = Path(source).expanduser().resolve()
    result = FirmwareAnalysisResult(source=str(source))
    emit_progress("firmware.inspect", "正在识别固件格式与架构")
    try:
        if not source.is_file() and not source.is_dir():
            raise ValueError("Input must be an existing file or directory")
        if source.is_dir():
            if destination is not None:
                raise ValueError("Directory input cannot be extracted; omit destination")
            if transform is not None:
                raise ValueError("Transform providers require a file input")
            result.observation = {"format": "directory"}
            result.rootfs_candidates = [str(p) for p in rootfs_candidates(source)]
            result.inventory = inventory_tree(source)
            emit_progress("firmware.inspect", "目录识别完成", state=result.state)
            return result
        result.sha256 = file_digest(source)
        result.observation = inspect_input(source)
        result.layout = inspect_layout(source)
        binary = identify_binary(source)
        if binary:
            result.observation["binary_format"] = binary[0]
            result.observation["binary_architecture"] = binary[1]
        result.observation["supported_binary_header"] = binary is not None
        with source.open("rb") as stream:
            magic = stream.read(4)
        result.observation["filesystem_hint"] = (
            "squashfs" if magic in (b"hsqs", b"sqsh", b"shsq", b"qshs") else None
        )
        if destination is None:
            if transform is not None:
                raise ValueError("Transform requires an explicit destination")
            emit_progress("firmware.inspect", "固件识别完成", state=result.state)
            return result
        destination = Path(destination).expanduser().resolve()
        destination.mkdir(parents=True, exist_ok=False)
        result.extraction_directory = str(destination)
        artifact = source
        if transform is not None:
            transformed_dir = destination / "transformed"
            transformed_dir.mkdir()
            artifact = Path(transform.transform(source, transformed_dir)).resolve()
            if not artifact.is_relative_to(transformed_dir) or not artifact.is_file():
                raise ValueError("Transform output must be a file inside its destination")
            result.transformations.append({"provider": transform.name,
                                           "output": str(artifact), "sha256": file_digest(artifact)})
        emit_progress("firmware.extract", "正在解包固件", evidence=str(destination))
        results = extract_firmware(artifact, destination / "extracted")
        result.tool_results = [item.model_dump() for item in results]
        result.rootfs_candidates = [str(p) for p in rootfs_candidates(destination / "extracted")]
        result.inventory = inventory_tree(destination / "extracted")
        # A tool can leave a plausible but partial tree after failing. Match
        # each candidate to a successful unpacker's output, not merely to the
        # existence of directories or an unrelated successful binwalk scan.
        successful_outputs = []
        for item in results:
            if not item.ok:
                continue
            for flag in ("-d", "-C"):
                if flag in item.command:
                    index = item.command.index(flag) + 1
                    if index < len(item.command):
                        successful_outputs.append(Path(item.command[index]).resolve())
        confirmed = result.rootfs_candidates and all(
            any(Path(candidate).is_relative_to(output) for output in successful_outputs)
            for candidate in result.rootfs_candidates
        )
        result.state = "EXTRACTED" if confirmed else "NEEDS_REVIEW"
        if result.rootfs_candidates and not confirmed:
            result.limitations.append("Some filesystem candidates lack successful extraction evidence; partial output requires review.")
    except (OSError, ValueError, TypeError, RuntimeError) as error:
        result.state = "FAILED"
        result.errors.append(str(error))
    emit_progress("firmware.complete", "固件分析结束，请查看结果", state=result.state,
                  evidence=result.extraction_directory)
    return result

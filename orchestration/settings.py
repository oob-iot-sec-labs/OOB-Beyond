"""Local workspace chat defaults, loaded once without changing host networking."""
import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError


SETTINGS_FILENAME = '.iot-chat.json'
MAX_SETTINGS_BYTES = 8192


class ChatSettings(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True, frozen=True)

    network: Literal['local', 'tap'] = 'local'
    tap_ifname: str = Field(default='oobtap0', pattern=r'^[A-Za-z0-9_-]{1,15}$')


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def load_settings(root: Path) -> ChatSettings:
    """Return defaults only for an absent file; reject invalid existing settings.

    This file is local configuration, not a deliverable or model instruction.
    Changes take effect on the next Conversation, never halfway through a chat.
    """
    path = Path(root) / SETTINGS_FILENAME
    try:
        with path.open('rb') as stream:
            raw = stream.read(MAX_SETTINGS_BYTES + 1)
    except FileNotFoundError:
        # A broken symlink is an invalid configuration, not an absent one.
        if path.is_symlink():
            raise ValueError(f'聊天配置无法读取：{path}') from None
        return ChatSettings()
    except OSError:
        raise ValueError(f'聊天配置无法读取：{path}') from None
    try:
        if len(raw) > MAX_SETTINGS_BYTES:
            raise ValueError('settings too large')
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_object)
        return ChatSettings.model_validate(data)
    except (UnicodeError, ValueError, ValidationError):
        # Do not echo arbitrary file contents into the terminal/model prompt.
        raise ValueError(
            f'无效聊天配置：{path}；应为不超过 {MAX_SETTINGS_BYTES} 字节的 JSON 对象，'
            '仅允许 network（local/tap）和 tap_ifname（1–15 位字母、数字、下划线或连字符）。'
        ) from None


def settings_prompt(settings: ChatSettings) -> str:
    """Stable, validated defaults for the planner's fixed system prefix."""
    values = json.dumps(settings.model_dump(), sort_keys=True)
    return (
        '\nWorkspace network defaults (validated configuration): ' + values + '\n'
        'For new emulation tasks, explicitly set task.network and task.tap_ifname; '
        'for dynamic_prepare tasks that create a session, set task.emulation.network '
        'and task.emulation.tap_ifname. Use these defaults unless the user has '
        'specified a different value. Explicit user choices in the current request or '
        'applicable conversation context take precedence over workspace defaults. '
        'Do not change the networking of an existing or borrowed session. '
        'These defaults do not grant permission to create TAP devices or run sudo. '
        'If TAP is unavailable, report the failure; do not silently fall back to local.\n'
    )

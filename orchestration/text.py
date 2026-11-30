"""UTF-8 boundaries without silently changing task paths or instructions."""
import json
import sys


def input_text(value):
    try:
        # Recover only a lossless UTF-8 byte sequence returned via surrogateescape.
        return value.encode('utf-8', errors='surrogateescape').decode('utf-8')
    except (UnicodeEncodeError, UnicodeDecodeError) as error:
        raise ValueError('输入包含无法解码的字符；本轮未执行。请将终端设置为 UTF-8 后重新输入，'
                         '或使用 --message 传入文本。不会自动替换路径中的字符。') from error


def json_text(value, **kwargs):
    # Preserve lone surrogates as JSON escapes in diagnostic data.
    return json.dumps(value, ensure_ascii=False, **kwargs).encode(
        'utf-8', errors='backslashreplace').decode('utf-8')


def print_text(value):
    encoding = getattr(sys.stdout, 'encoding', None) or 'utf-8'
    print(str(value).encode(encoding, errors='backslashreplace').decode(encoding), flush=True)

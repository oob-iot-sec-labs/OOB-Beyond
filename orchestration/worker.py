"""Execute one typed chat operation inside its owned process scope."""
import json
from pathlib import Path
import sys

from pydantic import TypeAdapter
from .models import Action
from .runtime import execute
from .text import json_text


def main():
    request, destination = map(Path, sys.argv[1:])
    try:
        data = json.loads(request.read_text(encoding='utf-8'))
        action = TypeAdapter(Action).validate_python(data['action'])
        result = execute(action, Path(data['root']), Path(data['evidence']))
    except Exception as error:
        result = {'state': 'FAILED', 'error': str(error), 'error_type': type(error).__name__,
                  'automatic_retry': False}
    temporary = destination.with_suffix('.tmp')
    temporary.write_text(json_text(result), encoding='utf-8')
    temporary.replace(destination)


if __name__ == '__main__':
    main()

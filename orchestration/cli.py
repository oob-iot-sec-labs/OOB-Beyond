"""Interactive and one-shot natural-language entrypoint."""
import argparse
import signal
import sys
from pathlib import Path

from agent.llm import load_env_file
from .session import Conversation
from .text import json_text, print_text
from .display import Presenter


def show(value):
    print_text(json_text(value, indent=2))


def show_plan(plan):
    show({'state': 'PLANNED' if plan.action else 'NEEDS_INPUT' if plan.clarification else 'ANSWERED',
          'plan': plan.model_dump()})


def main(argv=None):
    parser = argparse.ArgumentParser(description='Natural-language IoT workbench')
    parser.add_argument('--message', help='Plan one natural-language request')
    parser.add_argument('--execute', action='store_true', help='Execute the planned action in one-shot mode')
    parser.add_argument('--manual', action='store_true', help='Preview one operation and use /run to execute')
    parser.add_argument('--json', action='store_true', help='Emit JSON Lines instead of human-readable output')
    parser.add_argument('--max-steps', type=int, default=6, choices=range(1, 21), help='Maximum tool calls per request')
    parser.add_argument('--context-chars', type=int, default=48000, help='History budget in characters, not exact tokens (16000–200000)')
    parser.add_argument('--task-timeout', type=int, default=600, choices=range(1, 86401), help='Wall-clock budget per user request in seconds')
    args = parser.parse_args(argv)
    if args.execute and not args.message:
        parser.error('--execute requires --message')
    if not 16000 <= args.context_chars <= 200000:
        parser.error('--context-chars must be between 16000 and 200000')
    if args.manual and args.execute:
        parser.error('--manual cannot be combined with --execute')
    load_env_file(Path('.env'))
    session = Conversation(Path.cwd(), context_chars=args.context_chars, task_timeout=args.task_timeout)
    display = Presenter(args.json)
    previous = {}
    def terminate(signum, frame):
        raise SystemExit(128 + signum)
    code = 1
    try:
        for sig in (signal.SIGTERM, signal.SIGHUP):
            previous[sig] = signal.signal(sig, terminate)
        code = _interact(args, session, display)
    finally:
        # A second terminal signal must not interrupt resource cleanup.
        for sig in (*previous, signal.SIGINT):
            if sig not in previous:
                previous[sig] = signal.getsignal(sig)
            signal.signal(sig, signal.SIG_IGN)
        try:
            cleanup = session.close()
            if isinstance(cleanup, dict):
                path = Path(session.directory) / 'cleanup.json'
                if cleanup['state'] == 'CLEANED':
                    display.info(f'聊天所属任务已清理；记录：{path}')
                else:
                    code = 1
                    display.error(f'聊天任务清理未完成，请检查：{path}')
        except Exception as error:
            code = 1
            display.error(f'聊天任务清理失败：{error}')
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)
    return code


def _interact(args, session, display):
    if args.message:
        try:
            if args.execute:
                display.info(f'详细记录：{session.directory}')
                result = session.interact(args.message, max_steps=args.max_steps, on_event=display.event)
                display.finish(result)
                return 0 if result['state'] in {'ANSWERED', 'WAITING_USER', 'WAITING_TASK'} else 1
            plan = session.propose(args.message)
            display.plan(plan, preview=True)
            display.usage(session.last_usage)
            display.info(f'详细记录：{session.directory}')
            return 0
        except (Exception, KeyboardInterrupt) as error:
            display.error(str(error))
            return 1
    display.info('描述任务即可执行；/context 查看上下文，/reset 清空上下文，/quit 退出。' if not args.manual else
          '手动模式：描述任务查看计划，/run 执行；/context 查看上下文，/reset 清空上下文，/quit 退出。')
    display.info(f'详细记录：{session.directory}')
    while True:
        try:
            if args.json:
                print('iot> ', end='', file=sys.stderr, flush=True)
            message = input('' if args.json else 'iot> ').strip()
            if message in {'/quit', '/exit', 'quit', 'exit'}:
                return 0
            if message == '/reset':
                session.reset()
                display.info('上下文与待执行计划已清空。')
            elif message == '/context':
                display.context(session.context_stats())
            elif message == '/run':
                if args.manual:
                    display.result(session.run(on_event=display.event))
                else:
                    display.info('/run 用于 --manual 模式；当前请直接描述任务。')
            elif message:
                if args.manual:
                    display.plan(session.propose(message), preview=True)
                    display.usage(session.last_usage)
                else:
                    display.finish(session.interact(message, max_steps=args.max_steps, on_event=display.event))
        except EOFError:
            return 0
        except KeyboardInterrupt:
            display.info('本轮已中断，上下文保留；外部任务状态需另行查询。')
        except Exception as error:
            display.error(str(error))

"""One cooperative wall-clock deadline per user request.

SDK calls receive the remaining timeout; no unsafe thread cancellation is used.
Worker termination has its own bounded grace period after the deadline.
"""
from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
import time


class TaskTimeLimit(TimeoutError):
    def __init__(self):
        super().__init__('本轮任务达到时间上限；停止后续操作。已启动的独立仿真可能仍在运行，'
                         '请查询状态或显式停止；退出聊天会清理本聊天所属任务。')


_deadline = ContextVar('chat_request_deadline', default=None)


def check_budget():
    deadline = _deadline.get()
    if deadline is not None and time.monotonic() >= deadline:
        raise TaskTimeLimit()


def remaining_timeout(limit):
    check_budget()
    deadline = _deadline.get()
    return limit if deadline is None else max(0.001, min(limit, deadline - time.monotonic()))


@contextmanager
def request_budget(seconds):
    # propose/run inside interact share its deadline. Manual calls start fresh.
    token = None
    if _deadline.get() is None:
        token = _deadline.set(time.monotonic() + seconds)
    try:
        yield
    finally:
        if token is not None:
            _deadline.reset(token)


def budgeted(method):
    @wraps(method)
    def wrapped(self, *args, **kwargs):
        with request_budget(self.task_timeout):
            return method(self, *args, **kwargs)
    return wrapped

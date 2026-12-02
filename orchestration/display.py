"""Human-readable chat output, with explicit JSON Lines mode for automation."""
from .text import json_text, print_text


STATES = {
    'WAITING_USER': '等待发送外部请求', 'WINDOW_ELAPSED': '观察窗口已结束，待收集证据',
    'NEEDS_SELECTION': '需要选择现有任务',
    'INSPECTED': '识别完成', 'EXTRACTED': '解包完成', 'NEEDS_REVIEW': '需要复核',
    'COMPLETED': '处理完成', 'PREPARED': '准备完成', 'READY': '服务已就绪',
    'VERIFIED': '标记验证成功', 'NOT_REPRODUCED': '本次未观察到标记',
    'FAILED': '执行失败', 'TIME_LIMIT': '达到任务时间上限', 'BUILD_FAILED': '环境构建失败',
    'STARTING': '正在启动', 'BOOTING': '正在开机', 'INITIALIZING': '正在初始化',
    'ADAPTING': '正在适配服务', 'STOPPING': '正在停止', 'STOPPED': '会话已停止',
    'NEEDS_ROOTFS': '需要选择文件系统目录', 'NEEDS_SERVICE': '需要指定服务',
    'NEEDS_ADAPTER': '缺少适配配置', 'NEEDS_ENVIRONMENT': '缺少仿真环境',
    'NEEDS_DEPENDENCIES': '缺少依赖', 'UNSUPPORTED_BACKEND': '当前后端不支持',
    'AMBIGUOUS_ADAPTER': '需要选择适配配置', 'WAITING_ADAPTATION': '等待服务验收',
    'DEGRADED': '会话状态退化', 'ORPHANED': '会话资源状态异常', 'EXPIRED': '会话已超时',
}
OPERATIONS = {
    ('trace_begin', None): '发现服务并开始观察',
    ('trace_control', 'status'): '查询观察状态',
    ('trace_control', 'finish'): '结束观察并收集证据',
    ('firmware', 'inspect'): '识别固件', ('firmware', 'extract'): '解包固件',
    ('audit', None): '静态审计', ('emulation', 'plan'): '检查仿真计划',
    ('emulation', 'prepare'): '准备仿真环境', ('emulation', 'start'): '启动仿真',
    ('session', 'status'): '查询会话', ('session', 'stop'): '停止会话',
    ('session', 'resume'): '继续会话', ('dynamic_prepare', None): '准备外部标记验证',
    ('dynamic_verify', None): '检查外部标记',
    ('trace', None): '采集动态进程证据',
}
LABELS = {
    'trace_id': '观察任务', 'port': 'Guest 服务端口',
    'source': '目标', 'destination': '解包目录', 'firmware': '固件', 'rootfs': '文件系统目录',
    'session_id': '会话', 'run_file': '验证记录', 'base_url': '目标地址', 'service': '服务',
    'goal': '适配目标', 'network': '网络模式', 'tap_ifname': 'TAP 网卡',
    'adapt': '启用适配', 'build_environment': '允许构建环境', 'timeout': '超时秒数',
    'expect_processes': '验收进程', 'expect_ports': '验收端口', 'http_guest_port': 'Guest HTTP 端口',
    'http_port': '本地 HTTP 端口', 'https_port': '本地 HTTPS 端口', 'ssh_port': '本地 SSH 端口',
    'marker_root': '标记观察目录', 'ready_timeout': '就绪等待秒数',
    'stop_created_session': '验证后停止新建会话', 'input_type': '输入类型',
                           'case_id': '用例', 'title': '标题', 'pid': 'Guest 进程 PID',
                           'duration': '观察时长', 'label': '观察标签',
}


class Presenter:
    def __init__(self, json_mode=False, verbose_usage=False):
        self.json_mode = json_mode
        self.verbose_usage = verbose_usage
        self.last_result = None
        self._usage_batches = []
        self._turn_active = False
        self._initial_usage = None

    def begin_turn(self, previous_usage=None):
        self.last_result = None
        self._usage_batches = []
        self._initial_usage = previous_usage
        self._turn_active = True

    def end_turn(self, last_usage=None):
        if not self._turn_active:
            return
        self._turn_active = False
        # Planning can fail after the provider reports usage, before the normal
        # usage event. Recover that batch without counting an earlier turn twice.
        if not self.json_mode and last_usage is not self._initial_usage:
            self.usage(last_usage)
        if not self.json_mode and self._usage_batches:
            entries = [row for batch in self._usage_batches for row in batch]
            def total(key):
                values = [row.get(key) for row in entries]
                if any(value is None for value in values):
                    return '未知'
                return f'{sum(values):,}'
            self.blank()
            print_text(f'本轮用量：输入 {total("input_tokens")} / 输出 {total("output_tokens")} tokens；'
                       f'缓存读取 {total("cached_tokens")} tokens')
        self._usage_batches = []
        self._initial_usage = None

    def emit(self, value):
        print_text(json_text(value))

    def blank(self):
        """Separate human-readable interaction blocks.

        JSON Lines consumers must receive one JSON object per line, so this is
        intentionally a no-op in machine-readable mode.
        """
        if not self.json_mode:
            print_text('')

    def info(self, message):
        self.emit({'type': 'info', 'message': message}) if self.json_mode else print_text(message)

    def error(self, message):
        self.emit({'type': 'error', 'message': message}) if self.json_mode else print_text(f'交互失败：{message}')

    def usage(self, entries):
        if not isinstance(entries, list) or not entries:
            return
        if self.json_mode:
            self.emit({'type': 'usage', 'usage': entries})
            return
        if any(entries is batch for batch in self._usage_batches):
            return
        self._usage_batches.append(entries)
        if self.verbose_usage:
            self._usage_details(entries)

    def _usage_details(self, entries):
        for row in entries:
            def value(key):
                return '未知' if row.get(key) is None else str(row[key])
            label = '上下文压缩' if row.get('phase') == 'compaction' else '模型用量'
            print_text(f'  {label}：输入 {value("input_tokens")} / 输出 {value("output_tokens")} tokens；'
                       f'缓存读取 {value("cached_tokens")} tokens')

    def context(self, stats):
        if self.json_mode:
            self.emit({'type': 'context', **stats})
            return
        print_text(f'上下文：历史与摘要 {stats["history_chars"]} / {stats["budget_chars"]} 字符，'
                   f'{stats["history_entries"]} 条记录；摘要 {stats["summary_chars"]} 字符。')
        print_text('此预算不含系统提示词、工具定义及当前消息，不等于模型 token 上限。')
        if stats['compaction_pending']:
            print_text('历史已超预算，下次模型请求前将压缩。')
        # Explicit inspection of historical usage must not enter this turn's totals.
        self._usage_details(stats['last_usage'])

    def plan(self, plan, step=None, preview=False):
        data = plan.model_dump() if hasattr(plan, 'model_dump') else plan
        if self.json_mode:
            self.emit({'type': 'plan', 'step': step, 'preview': preview, 'plan': data})
            return
        action = data.get('action')
        if not action:
            if preview:
                print_text(data.get('clarification') or data['explanation'])
            return
        self.blank()
        title = OPERATIONS.get((action['kind'], action.get('operation')), action['kind'])
        prefix = '计划（尚未执行）' if preview else f'第 {step} 步' if step else '计划'
        print_text(f'{prefix}：{title}')
        print_text(data['explanation'])
        # All supplied action parameters remain reviewable, especially in manual mode.
        def fields(values):
            for key, value in values.items():
                if key in {'kind', 'operation', 'schema_version'} or value is None or value == '' or value == []:
                    continue
                if isinstance(value, dict):
                    fields(value)
                else:
                    rendered = ('是' if value else '否') if isinstance(value, bool) else (
                        '、'.join(map(str, value)) if isinstance(value, list) else str(value))
                    print_text(f'  {LABELS.get(key, key)}：{rendered}')
        if preview:
            fields(action)
        else:
            task = action.get('task', {})
            target = action.get('source') or action.get('run_file') or action.get('session_id') or task.get('firmware') or task.get('session_id')
            if target:
                print_text(f'  目标：{target}')

    def result(self, result):
        self.last_result = result
        if self.json_mode:
            self.emit({'type': 'result', 'result': result})
            return
        self.blank()
        print_text(f'结果：{STATES.get(result.get("state"), result.get("state", "状态未知"))}')
        if result.get('verification_state'):
            state = result['verification_state']
            print_text(f'  标记观察：{STATES.get(state, state)}')
        if result.get('readiness'):
            readiness = result['readiness']
            print_text(f'  服务验收：{readiness.get("reason", "尚未完成")}')
        if (result.get('observation') or {}).get('state') in {'CRASH_OBSERVED', 'EXIT_OBSERVED', 'NO_CRASH_OBSERVED'}:
            observation = result['observation']
            print_text(f'  动态观察：{observation.get("state", "未知")}，系统调用 {observation.get("counts", {}).get("syscalls", 0)} 次')
        if result.get('state') == 'WAITING_USER' and result.get('duration'):
            print_text(f'  观察窗口：最多 {result["duration"]} 秒；请发送请求后说“结束观察”。')
        for key, label in [('source', '目标'), ('sha256', 'SHA256'), ('session_id', '会话'),
                           ('trace_id', '观察任务'), ('deadline', '观察截止时间'),
                           ('http', '访问地址'), ('base_url', '目标地址'), ('marker', '需创建的标记文件'),
                           ('run_file', '验证记录'), ('error', '原因'), ('evidence', '详细记录')]:
            if result.get(key):
                print_text(f'  {label}：{result[key]}')
        observed = result.get('observation') or result.get('observed') or {}
        if any(key in observed for key in ('format', 'architecture', 'bits', 'endianness', 'size')):
            print_text('  文件观察：' + '，'.join(f'{label}={observed[key]}' for key, label in
                       [('format', '格式'), ('architecture', '架构'), ('bits', '位数'),
                        ('endianness', '字节序'), ('size', '大小')] if key in observed))
        layout = result.get('layout') or {}
        if layout:
            print_text(f'  结构候选：扫描 {layout.get("scanned_bytes", 0)} 字节，发现 {len(layout.get("regions", []))} 项；'
                       f'分区 {len(layout.get("partitions", []))} 项，截断={"是" if layout.get("truncated") else "否"}')
        inventory = result.get('inventory') or {}
        if inventory:
            print_text(f'  文件系统清单：文件 {inventory.get("regular_files", 0)}，目录 {inventory.get("directories", 0)}，'
                       f'ELF {inventory.get("elf_files", 0)}，架构 {inventory.get("architectures", {})}')
        for key, label in [('errors', '错误'), ('limitations', '限制'), ('next_steps', '下一步'),
                           ('rootfs_candidates', '文件系统候选'), ('candidates', '候选')]:
            values = result.get(key) or []
            for value in values[:5]:
                print_text(f'  {label}：{value}')
            if len(values) > 5:
                print_text(f'  其余 {len(values) - 5} 项请查看详细记录。')

    def event(self, value):
        if value['type'] == 'progress':
            if self.json_mode:
                self.emit(value)
            else:
                elapsed = value.get('elapsed_seconds', 0)
                session = f' [{value["session_id"]}]' if value.get('session_id') else ''
                prefix = '仍在等待，最近状态：' if value.get('heartbeat') else ''
                self.blank()
                print_text(f'[进度]{session} {prefix}{value["message"]}（已等待 {elapsed:.0f} 秒）')
                readiness = value.get('readiness') or {}
                reason = readiness.get('reason')
                if reason and reason not in value['message']:
                    print_text(f'  服务验收：{reason}')
                if value.get('evidence') and not value.get('heartbeat'):
                    print_text(f'  记录：{value["evidence"]}')
            return
        if value['type'] == 'plan':
            self.plan(value['plan'], step=value.get('step'))
        elif value['type'] == 'usage':
            self.usage(value['usage'])
        else:
            self.result(value['result'])

    def finish(self, value):
        if self.json_mode:
            self.emit({'type': 'final', **value})
            return
        nested = value.get('result')
        if nested and nested != self.last_result:
            self.result(nested)
        text = value.get('answer') or value.get('message')
        if text:
            self.blank()
            print_text(text)
        elif not nested:
            self.result(value)

import unittest

from tools.trace_evidence import parse_strace


class TraceEvidenceTests(unittest.TestCase):
    def test_delivered_signal_and_resumed_call_are_not_crash(self):
        result = parse_strace(
            '[pid 31] 10:20:30.000001 read(3,  <unfinished ...>\n'
            '[pid 31] 10:20:30.000002 --- SIGSEGV {si_signo=SIGSEGV, si_code=SI_USER} ---\n'
            '[pid 31] 10:20:30.000003 <... read resumed>"a", 1) = 1\n')
        self.assertEqual(result['state'], 'NO_CRASH_OBSERVED')
        self.assertEqual(result['syscall_counts'], {'read': 1})
        self.assertEqual(result['counts']['resumed'], 1)
        self.assertEqual(result['counts']['signals'], 1)
        self.assertEqual(result['events'][2]['pid'], 31)
        self.assertEqual(result['events'][2]['time'], '10:20:30.000003')

    def test_child_fatal_record_overrides_parent_normal_exit(self):
        result = parse_strace(
            '40 10:20:30.1 clone(child_stack=NULL, flags=SIGCHLD) = 41\n'
            '41 10:20:30.2 +++ killed by SIGBUS (core dumped) +++\n'
            '40 10:20:30.3 +++ exited with 0 +++\n')
        self.assertEqual(result['state'], 'CRASH_OBSERVED')
        self.assertEqual(result['counts']['crashes'], 1)
        self.assertEqual(result['counts']['exits'], 1)
        self.assertEqual(result['events'][1]['line_number'], 2)
        self.assertEqual(result['events'][1]['pid'], 41)

    def test_no_pid_normal_exit(self):
        result = parse_strace('10:20:30.1 exit_group(7) = ?\n+++ exited with 7 +++\n')
        self.assertEqual(result['state'], 'EXIT_OBSERVED')
        self.assertEqual(result['events'][1]['exit_code'], 7)
        self.assertIsNone(result['events'][1]['pid'])

    def test_only_fatal_terminal_signals_are_crashes(self):
        for signal in ('SIGSEGV', 'SIGBUS', 'SIGILL', 'SIGABRT', 'SIGFPE'):
            with self.subTest(signal=signal):
                self.assertEqual(parse_strace(f'+++ killed by {signal} +++\n')['state'], 'CRASH_OBSERVED')
        for signal in ('SIGTERM', 'SIGKILL', 'SIGPIPE'):
            with self.subTest(signal=signal):
                result = parse_strace(f'+++ killed by {signal} +++\n')
                self.assertEqual(result['state'], 'NO_CRASH_OBSERVED')
                self.assertEqual(result['events'][0]['kind'], 'termination')

    def test_quoted_or_embedded_terminal_text_cannot_forge_crash(self):
        result = parse_strace(
            'write(1, "+++ killed by SIGSEGV +++", 27) = 27\n'
            '"+++ killed by SIGABRT +++"\n'
            'strace: +++ killed by SIGBUS +++\n'
            '+++ killed by SIGILL +++ garbage\n')
        self.assertEqual(result['state'], 'NO_CRASH_OBSERVED')
        self.assertEqual(result['syscall_counts'], {'write': 1})
        self.assertEqual(result['counts']['unparsed'], 3)

    def test_event_cap_does_not_erase_later_crash(self):
        result = parse_strace('read(0, "x", 1) = 1\n+++ killed by SIGSEGV +++\n', max_events=1)
        self.assertEqual(result['state'], 'CRASH_OBSERVED')
        self.assertEqual(len(result['events']), 1)
        self.assertEqual(result['events_truncated'], 1)

    def test_partial_abbreviated_and_oversized_lines_report_limitations(self):
        result = parse_strace('write(1, "abc"..., 500) = 500\n' + 'x' * 17000 + '\n+++ killed by SIGSE')
        self.assertEqual(result['counts']['truncated'], 3)
        self.assertEqual(result['counts']['unparsed'], 2)
        self.assertEqual(result['state'], 'NO_CRASH_OBSERVED')
        self.assertTrue(any('incomplete' in s for s in result['limitations']))

    def test_empty_trace_does_not_assert_safety(self):
        result = parse_strace('')
        self.assertEqual(result['state'], 'NO_CRASH_OBSERVED')
        self.assertEqual(result['counts']['lines'], 0)
        self.assertTrue(any('not proof of safety' in s for s in result['limitations']))

    def test_limits_are_strict_and_zero_keeps_counts(self):
        for invalid in (-1, 10001, True, 1.5, '2'):
            with self.assertRaises(ValueError):
                parse_strace('', max_events=invalid)
        result = parse_strace('+++ exited with 0 +++\n', max_events=0)
        self.assertEqual(result['events'], [])
        self.assertEqual(result['counts']['exits'], 1)

    def test_padded_pid_and_malformed_large_integer_are_safe(self):
        result = parse_strace('  27 10:20:30.123 +++ exited with 0 +++\n'
                              + '+++ exited with ' + '9' * 5000 + ' +++\n')
        self.assertEqual(result['events'][0]['pid'], 27)
        self.assertEqual(result['counts']['exits'], 1)
        self.assertEqual(result['counts']['unparsed'], 1)


if __name__ == '__main__':
    unittest.main()

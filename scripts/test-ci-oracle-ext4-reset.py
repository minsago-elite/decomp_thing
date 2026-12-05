#!/usr/bin/env python3
"""Unprivileged transport/deadline controls; these do not qualify mounted reset."""
import copy
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / 'scripts/ci-oracle-ext4-reset.py'
SPEC = importlib.util.spec_from_file_location('reset_fixture', PATH)
FIXTURE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FIXTURE)


class FixtureTests(unittest.TestCase):
    def setUp(self):
        directory = ROOT / 'build/issue933-evidence/fixture-tests'
        directory.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=directory)
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.summary = {'schemaVersion': 1, 'completed': [], 'startBudget': {
            'bootId': '11111111-1111-4111-8111-111111111111', 'sessionId': 'a' * 64,
            'timestampsMonotonicNs': [], 'lastTerminalMonotonicNs': 0}}

    def test_fifo_snapshot_refuses_under_outer_process_deadline(self):
        fifo = self.directory / 'fifo'
        os.mkfifo(fifo)
        code = ('import importlib.util,sys; s=importlib.util.spec_from_file_location("f",sys.argv[1]); '
                'm=importlib.util.module_from_spec(s); s.loader.exec_module(m); '
                'm.read_regular(m.Path(sys.argv[2]),4096)')
        result = subprocess.run([sys.executable, '-B', '-c', code, str(PATH), str(fifo)],
                                capture_output=True, timeout=2)
        self.assertNotEqual(0, result.returncode)
        self.assertIn(b'owned regular file', result.stderr)

    def child(self, code):
        return subprocess.Popen([sys.executable, '-B', '-c', code], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, process_group=0)

    def test_bounded_child_success_captures_and_reaps(self):
        process = self.child('print("measured")')
        result = FIXTURE.collect_process(process, timeout=2, maximum=128)
        self.assertEqual((0, b'measured\n', b''), result)
        with self.assertRaises(ChildProcessError):
            os.waitpid(process.pid, os.WNOHANG)

    def test_output_overflow_kills_and_reaps_child(self):
        process = self.child('import os,time; os.write(1,b"x"*8192); time.sleep(30)')
        with self.assertRaisesRegex(FIXTURE.QualificationError, 'output exceeded'):
            FIXTURE.collect_process(process, timeout=2, maximum=32)
        self.assertEqual(-9, process.returncode)

    def test_inherited_pipe_cannot_extend_outer_deadline(self):
        process = self.child('import os,time; p=os.fork(); time.sleep(30) if p==0 else os._exit(0)')
        with self.assertRaisesRegex(FIXTURE.QualificationError, 'deadline'):
            FIXTURE.collect_process(process, timeout=.2, maximum=64)
        self.assertEqual(0, process.returncode)

    def pace(self, now, summary=None):
        summary = copy.deepcopy(summary or self.summary)
        clock = [now]
        writes = []
        def sleep(seconds):
            clock[0] += round(seconds * 1_000_000_000)
        with mock.patch.object(FIXTURE, 'load_summary', return_value=summary), \
             mock.patch.object(FIXTURE.time, 'monotonic_ns', side_effect=lambda: clock[0]), \
             mock.patch.object(FIXTURE.time, 'sleep', side_effect=sleep) as sleeper, \
             mock.patch.object(FIXTURE, 'write_owned', side_effect=lambda path,data,*args: writes.append(json.loads(data))):
            FIXTURE.pace_submission()
        return sleeper, writes

    def test_first_submission_is_charged_before_broker(self):
        sleeper, writes = self.pace(5_000_000_000)
        sleeper.assert_not_called()
        self.assertEqual([5_000_000_000], writes[0]['startBudget']['timestampsMonotonicNs'])

    def test_submission_spacing_is_persisted(self):
        self.summary['startBudget']['timestampsMonotonicNs'] = [5_000_000_000]
        sleeper, writes = self.pace(6_000_000_000)
        sleeper.assert_called_once_with(1.1)
        self.assertEqual([5_000_000_000, 7_100_000_000], writes[0]['startBudget']['timestampsMonotonicNs'])

    def test_queued_start_delay_is_paced_from_actual_terminal_observation(self):
        self.summary['startBudget'].update(timestampsMonotonicNs=[5_000_000_000], lastTerminalMonotonicNs=15_000_000_000)
        sleeper, writes = self.pace(15_500_000_000)
        sleeper.assert_called_once_with(1.6)
        self.assertEqual(17_100_000_000, writes[0]['startBudget']['timestampsMonotonicNs'][-1])

    def test_sixty_four_attempt_limit_refuses_without_sleep_or_write(self):
        self.summary['startBudget']['timestampsMonotonicNs'] = [1+i*2_100_000_000 for i in range(64)]
        with mock.patch.object(FIXTURE, 'load_summary', return_value=self.summary), \
             mock.patch.object(FIXTURE.time, 'sleep') as sleep, mock.patch.object(FIXTURE, 'write_owned') as write:
            with self.assertRaisesRegex(FIXTURE.QualificationError, 'budget exhausted'):
                FIXTURE.pace_submission()
        sleep.assert_not_called(); write.assert_not_called()

    def test_regressed_clock_refuses_without_counter_reset(self):
        self.summary['startBudget']['lastTerminalMonotonicNs'] = 10
        with self.assertRaisesRegex(FIXTURE.QualificationError, 'clock regressed'):
            self.pace(9)
        self.assertEqual(10, self.summary['startBudget']['lastTerminalMonotonicNs'])

    def test_summary_refuses_missing_terminal_changed_boot_session_or_bad_spacing(self):
        parser = types.SimpleNamespace(parse_canonical=json.loads, boot_id=lambda:self.summary['startBudget']['bootId'])
        changes = [lambda b:b.pop('lastTerminalMonotonicNs'), lambda b:b.update(bootId='bad'),
                   lambda b:b.update(sessionId='b'*64), lambda b:b.update(timestampsMonotonicNs=[1,2])]
        for change in changes:
            altered = copy.deepcopy(self.summary); change(altered['startBudget'])
            with self.subTest(budget=altered), mock.patch.object(FIXTURE,'core',return_value=parser), \
                 mock.patch.object(FIXTURE,'read_regular',return_value=FIXTURE.canonical(altered)), \
                 mock.patch.object(FIXTURE,'load_fixture',return_value={'sessionId':'a'*64}):
                with self.assertRaises(FIXTURE.QualificationError): FIXTURE.load_summary()

    def test_terminal_observation_persists_without_inventing_submission(self):
        with mock.patch.object(FIXTURE,'load_summary',return_value=self.summary), \
             mock.patch.object(FIXTURE.time,'monotonic_ns',return_value=99), \
             mock.patch.object(FIXTURE,'write_owned') as write:
            FIXTURE.record_terminal()
        saved=json.loads(write.call_args.args[1])
        self.assertEqual(99,saved['startBudget']['lastTerminalMonotonicNs'])
        self.assertEqual([],saved['startBudget']['timestampsMonotonicNs'])

    def test_case_cannot_overwrite_evidence_before_all_artifacts_delivered(self):
        installation={'completed':[{'caseId':'K01'}], 'active':{'finished':True,'retrieved':['events.json']}}
        with self.assertRaisesRegex(FIXTURE.QualificationError,'not been delivered'):
            FIXTURE.prepare_case(installation,'K02')

    def test_case_order_keeps_teardown_after_candidate_cutpoints(self):
        with self.assertRaisesRegex(FIXTURE.QualificationError,'case order'):
            FIXTURE.prepare_case({'completed':[{}]*29,'active':None},'K30')

    def test_incomplete_case_cannot_get_passing_receipt(self):
        case=types.SimpleNamespace(active={'finished':False,'outcome':'prepared'},case_id='K28')
        with self.assertRaisesRegex(FIXTURE.QualificationError,'required outcome'):
            FIXTURE.finish_case(case)

    def test_artifact_enum_refuses_before_reading(self):
        with mock.patch.object(FIXTURE,'read_regular') as read:
            with self.assertRaises(FIXTURE.QualificationError):
                FIXTURE.artifact(types.SimpleNamespace(active={'finished':True}), '../state.json')
        read.assert_not_called()

    def test_partial_installation_inspection_records_service_uncertainty_without_mutation(self):
        processes=[]
        def popen(argv,**kwargs):
            processes.append(argv); return object()
        with mock.patch.object(FIXTURE.Path,'lstat',side_effect=FileNotFoundError('absent')), \
             mock.patch.object(FIXTURE.subprocess,'Popen',side_effect=popen), \
             mock.patch.object(FIXTURE,'collect_process',return_value=(0,b'LoadState=not-found\n',b'')):
            result=FIXTURE.inspect_partial_installation()
        self.assertFalse(result['ownershipAuthenticated'])
        self.assertFalse(result['capacityReleased'])
        self.assertFalse(result['cleanupAttempted'])
        self.assertEqual('RESERVATION_STATUS_UNVERIFIED',result['disposition'])
        self.assertEqual(2,len(processes))
        self.assertTrue(all(argv[:3]==['/usr/bin/systemctl','show','--no-pager'] for argv in processes))
        self.assertEqual({'decomp-oracle-ext4-reset-ci.service','decomp-oracle-ext4-reset-retain.target'},
                         {argv[-1] for argv in processes})
        self.assertEqual(5,len(result['errors']))

    def case(self, number):
        active={'caseId':number,'sessionToken':'a'*64,'events':[],
                'observations':FIXTURE.empty_observations(number),'formatterCount':0,
                'before':{'scratch':'/owned/scratch'},'after':{},'outcome':'prepared'}
        return FIXTURE.Case({'active':active},number)

    def test_bounded_work_observation_uses_completed_retirement_and_durable_attempt_count(self):
        spec = importlib.util.spec_from_file_location('work_core', ROOT / 'scripts/oracle-ext4-reset.py')
        core = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(core)
        invocation = '1' * 32
        intent = 'a' * 64
        value = {'phase': 'PUBLISHED', 'previousGeneration': 2, 'intentId': intent,
                 'old': {'mount': {'id': 42}}, 'custodian': {'invocation': invocation},
                 'formatter': {'argvSha256': 'b' * 64}}
        work = {'schemaVersion': 1, 'intentId': intent, 'invocationId': invocation,
                'oldMountId': 42, 'rootOpens': 2, 'oldTreeEntriesVisited': 0,
                'oldContentBytesRead': 0, 'directoryScans': 0, 'contentReadCalls': 0}
        formatter = {'schemaVersion': 1, 'intentId': intent, 'invocationId': invocation,
                     'argvSha256': 'b' * 64, 'previousHash': '0' * 64, 'launchAttempts': 1}

        for fault in (None, 'entry', 'missing-root', 'wrong-mount', 'attempts'):
            with self.subTest(fault=fault):
                case = self.case('K04')
                case.active['before'].update(generation='2', mountId=42)
                # The old save-trace counter must not be the evidence source.
                case.active['formatterCount'] = 5
                observed, attempt = dict(work), dict(formatter)
                if fault == 'entry':
                    observed['oldTreeEntriesVisited'] = 1
                elif fault == 'missing-root':
                    observed['rootOpens'] = 0
                elif fault == 'wrong-mount':
                    observed['oldMountId'] = 43
                elif fault == 'attempts':
                    attempt['launchAttempts'] = 2
                attempt['selfHash'] = core.sha256(core.canonical(attempt))
                data = {'retire-work.json': core.canonical(observed), 'diagnostic.json': core.canonical(attempt)}
                with mock.patch.object(FIXTURE, 'core', return_value=core), \
                     mock.patch.object(FIXTURE, 'state', return_value=value), \
                     mock.patch.object(FIXTURE, 'read_regular', side_effect=lambda path, bound: data[path.name]):
                    if fault is None:
                        case.observe_reset_work()
                        self.assertEqual({'oldTreeEntriesVisited': 0, 'oldContentBytesRead': 0, 'mutatorCount': 1},
                                         case.observations['facts'])
                        self.assertEqual([observed, attempt], [event['details'] for event in case.events])
                    else:
                        with self.assertRaises(FIXTURE.QualificationError):
                            case.observe_reset_work()
                        self.assertEqual([], case.events)

    def test_both_alias_restorations_are_required_and_reported(self):
        case=self.case('K23')
        calls=[]
        @contextlib.contextmanager
        def mutation(name):
            calls.append(name)
            yield {'canaryBeforeSha256':'b'*64,'canaryAfterSha256':'b'*64,'cleanup':True}
        with mock.patch.object(case,'mutation',side_effect=mutation), \
             mock.patch.object(case,'unsafe_before_request'), mock.patch.object(case,'reset'), \
             mock.patch.object(case,'save'), mock.patch.object(FIXTURE,'snapshot',return_value={}):
            case.exercise()
        self.assertEqual(['visible_alias','nested_mount'],calls)
        self.assertEqual(['alias','nested-mount'],[item['label'] for item in case.observations['canaries']])
        self.assertIs(True,case.observations['facts']['restored'])

    def test_teardown_instance_is_authenticated_before_replacement_then_reused(self):
        case=self.case('K30'); calls=[]
        MutationError=type('MutationError',(RuntimeError,),{})
        def fence():
            calls.append('fence')
            if calls.count('fence')==1:
                raise MutationError('original filesystem mount differs')
            return {'disposition':'RESERVED_UNMOUNTED'}
        cleanup=types.SimpleNamespace(fence_and_unmount=fence)
        def construct():
            calls.append('authenticate'); return cleanup
        @contextlib.contextmanager
        def replacement(name):
            self.assertEqual(['authenticate'],calls)
            calls.append('replace')
            yield {'canaryBeforeSha256':'b'*64,'canaryAfterSha256':'b'*64,'cleanup':True}
            calls.append('restore')
        authority=types.SimpleNamespace(mount_table=lambda:[],loop_identity=lambda *args:{'path':'/dev/loop1'})
        with mock.patch.object(case,'mutations',side_effect=construct), \
             mock.patch.object(case,'mutation',side_effect=replacement), \
             mock.patch.object(case,'unsafe_before_request'), mock.patch.object(case,'save'), \
             mock.patch.object(FIXTURE,'core',return_value=authority), \
             mock.patch.object(FIXTURE,'state',return_value={'loop':{'path':'/dev/loop1'},'owner':{}}):
            case.exercise()
        self.assertEqual(['authenticate','replace','fence','restore','fence'],calls)
        self.assertTrue(case.observations['facts']['retainedReservation'])

    def test_arbitrary_teardown_failure_cannot_count_as_alien_refusal(self):
        case=self.case('K30')
        @contextlib.contextmanager
        def replacement(name):
            yield {}
        cleanup=types.SimpleNamespace(fence_and_unmount=mock.Mock(side_effect=RuntimeError('unrelated failure')))
        with mock.patch.object(case,'mutations',return_value=cleanup), \
             mock.patch.object(case,'mutation',side_effect=replacement), \
             mock.patch.object(case,'unsafe_before_request'):
            with self.assertRaisesRegex(FIXTURE.QualificationError,'unexpected reason'):
                case.exercise()
        self.assertFalse(case.events)

    def test_probe_canary_matches_operation_identity(self):
        token='a'*64
        path=FIXTURE.probe_canary('K31',token,'hold-canary',str(FIXTURE.ROOT/'public/g-0000000000000001/scratch'))
        identity=FIXTURE.digest(f'K31:{token}:hold-canary'.encode())
        self.assertEqual('.decomp-oracle-lease-'+identity,path.parent.parent.name)
        with self.assertRaises(FIXTURE.QualificationError):
            FIXTURE.probe_canary('K31',token,'hold-canary','/tmp/unowned')


if __name__=='__main__':
    unittest.main()

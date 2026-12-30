"""Test the expanded NSIS retry branches with fake schtasks results, without installing."""
import re
import sys
from pathlib import Path

# Pass the UTF-8 output of makensis -PPO setup.nsi from the packaging directory.
source = Path(sys.argv[1]).read_text(encoding='utf-8-sig')
version = (Path(__file__).resolve().parents[1] / 'VERSION').read_text().strip()
assert f'started-{version}.txt' in source and f'"FileVersion" "{version}"' in source
assert source.count('CreateMutexW(') == 2 and source.count('SetErrorLevel 1618') == 2
assert source.index('/Create /TN') < source.index('/End /TN') < source.index('Rename ')
assert source.count('/Create /TN') == 3
assert source.count('Sleep $Delay') == 3
repair = f'OutFile "ClassPowerRepair-{version}.exe"' in source
if repair:
    assert source.index('StrCmp $5 "2" repair_confirm') < source.index('/SD IDNO IDYES') < source.index('SetOutPath')
    probe = r'"$PLUGINSDIR\CheckUpdateTask.exe" "$INSTDIR\ClassPowerUpdate.exe"'
    assert '/Query /TN' not in source and '/FO LIST' not in source
    assert source.count(probe) == 2
    assert source.index(probe) < source.index('/Create /TN') < source.rindex(probe) < source.index('/End /TN')
    assert '/Run /TN "ClassPower-Update"' not in source
    assert 'StrCpy $AddedUpdate "1"' not in source
else:
    probe = '/Query /TN'
    assert source.index(probe) < source.index('/Create /TN')
    assert 'CheckUpdateTask.exe' not in source
    assert 'OutFile "ClassPowerSetup.exe"' in source
# Ignore the shared time-formatting function body. File and process I/O are mocked.
source = re.sub(r'(?ms)^\.GetTime_inst:.*?^GetTime_inst_DONE:', 'GetTime_inst_DONE:', source)
lines = [s.strip() for s in source.splitlines() if s.strip() not in ('', '"') and not s.startswith('!')]
labels = {s[:-1]: i for i, s in enumerate(lines) if s.endswith(':')}


def simulate(task, replies, exists=False, recheck=True):
    create = next(i for i, s in enumerate(lines) if f'/Create /TN "{task}"' in s)
    start = probe if task == 'ClassPower-Update' else 'StrCpy $Attempt 0'
    pc = max(i for i in range(create) if start in lines[i])
    registers = {}
    sleeps = []
    replies = iter(replies)
    for _ in range(500):
        line = lines[pc]
        pc += 1
        op, *args = line.replace('`', '').replace('"', '').split()
        if probe in line:
            registers['$0'] = '0' if (exists if pc <= create else recheck) else '1'
        elif '/Create /TN' in line:
            assert pc - 1 == create
            registers['$0'] = next(replies)
        elif op == 'StrCpy':
            registers[args[0]] = registers.get(args[1], args[1])
        elif op == 'IntOp':
            dest, src, symbol, arg = args
            a, b = int(registers[src]), int(arg)
            assert symbol in ('+', '*')
            registers[dest] = str(a + b if symbol == '+' else a * b)
        elif op == 'Sleep':
            sleeps.append(int(registers[args[0]]))
        elif op in ('StrCmp', 'IntCmp', 'Goto'):
            if op == 'Goto':
                dest = args[0]
            else:
                left, right, *targets = re.findall(r'`([^`]*)`', line)
                a, b = registers[left], right
                idx = 0 if a == b else (1 if op == 'StrCmp' or int(a) < int(b) else 2)
                dest = targets[idx]
            if dest in ('failed', 'rollback'):
                return dest, sleeps
            if dest:
                pc = labels[dest]
        elif '/End /TN' in line:
            raise AssertionError('unexpected task boundary')
        if lines[pc].startswith(('StrCpy $Step "注册用户桌面任务"', 'StrCpy $Step "启动客户端"')) or '/End /TN' in lines[pc]:
            return 'ok', sleeps
    raise AssertionError('retry did not terminate')


if repair:
    assert simulate('ClassPower-Update', ['1', '0'], exists=True) == ('ok', [500])
    assert simulate('ClassPower-Update', ['0'], recheck=False) == ('failed', [])
else:
    assert simulate('ClassPower-Update', [], exists=True) == ('ok', [])
for name in ('ClassPower-Update', 'ClassPower-LAN', 'ClassPower-Desktop'):
    failure = 'failed' if name.endswith('Update') else 'rollback'
    for n in range(5):
        assert simulate(name, ['1'] * n + ['0']) == ('ok', [500, 1000, 2000, 4000][:n])
    assert simulate(name, ['1'] * 5) == (failure, [500, 1000, 2000, 4000])
    for code in ('timeout', 'error'):
        assert simulate(name, [code]) == (failure, [])
print('PASS: simulated NSIS task registration, recheck and bounded backoff' if repair else 'PASS: simulated NSIS task registration, skip existing task and bounded backoff')

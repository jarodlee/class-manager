"""Print a synthetic 50-seat roster with three additional teacher devices."""
for i in range(1,9):
    for j in range(1,8 if i in (7,8) else 7):
        print(f'{chr(64+i)}{j}\t02:00:00:00:{i:02}:{j:02}')
for n in (1,2):
    print(f'口语测试电脑-{n}\t02:00:00:01:00:{n:02};02:00:00:02:00:{n:02}')
print('教师机\t02:00:00:03:00:01')

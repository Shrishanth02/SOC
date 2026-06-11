<?php
declare(strict_types=1);

require __DIR__ . '/../core/Sigma.php';

use Spectranox\Core\Sigma;

// We need to invoke the private evalCondition() — use a Reflection bridge.
$ref = new ReflectionMethod(Sigma::class, 'evalCondition');
$ref->setAccessible(true);
$eval = fn(string $cond, array $m) => $ref->invoke(null, $cond, $m);

$cases = [
    // [condition, matched-map, expected]
    ['*',                                 ['sel1' => true],                          true],
    ['*',                                 ['sel1' => false],                         false],
    ['sel1',                              ['sel1' => true],                          true],
    ['sel1',                              ['sel1' => false],                         false],
    ['sel1 and sel2',                     ['sel1' => true, 'sel2' => true],          true],
    ['sel1 and sel2',                     ['sel1' => true, 'sel2' => false],         false],
    ['sel1 or sel2',                      ['sel1' => false, 'sel2' => true],         true],
    ['sel1 or sel2',                      ['sel1' => false, 'sel2' => false],        false],
    ['not sel1',                          ['sel1' => false],                         true],
    ['not sel1',                          ['sel1' => true],                          false],
    ['sel1 and not sel2',                 ['sel1' => true, 'sel2' => false],         true],
    ['sel1 and not sel2',                 ['sel1' => true, 'sel2' => true],          false],
    ['(sel1 or sel2) and sel3',           ['sel1' => false, 'sel2' => true, 'sel3' => true],  true],
    ['(sel1 or sel2) and sel3',           ['sel1' => false, 'sel2' => true, 'sel3' => false], false],
    ['sel1 and (sel2 or sel3)',           ['sel1' => true, 'sel2' => false, 'sel3' => true],  true],
    ['any of them',                       ['sel1' => false, 'sel2' => true],         true],
    ['any of them',                       ['sel1' => false, 'sel2' => false],        false],
    ['all of them',                       ['sel1' => true, 'sel2' => true],          true],
    ['all of them',                       ['sel1' => true, 'sel2' => false],         false],
    ['any of selection*',                 ['selection_a' => false, 'selection_b' => true, 'other' => false], true],
    ['all of selection*',                 ['selection_a' => true, 'selection_b' => true, 'other' => false], true],
    ['all of selection*',                 ['selection_a' => true, 'selection_b' => false],   false],
    // Injection attempts — must return false (or at worst, evaluate harmlessly)
    ['system("rm -rf /")',                ['sel1' => true],                          false],
    ['phpinfo()',                         ['sel1' => true],                          false],
    ['1; phpinfo();',                     ['sel1' => true],                          false],
    ['$_GET[x]',                          ['sel1' => true],                          false],
];

$pass = 0; $fail = 0;
foreach ($cases as [$cond, $m, $expected]) {
    $got = $eval($cond, $m);
    if ($got === $expected) {
        $pass++;
        echo "PASS  " . str_pad($cond, 36) . "  => " . ($got ? 'true' : 'false') . "\n";
    } else {
        $fail++;
        echo "FAIL  " . str_pad($cond, 36) . "  expected " . ($expected?'true':'false') . " got " . ($got?'true':'false') . "\n";
    }
}

echo "\n$pass passed, $fail failed of " . count($cases) . " cases.\n";
exit($fail > 0 ? 1 : 0);

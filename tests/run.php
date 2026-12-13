<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "Run this from the CLI.\n");
    exit(1);
}

putenv('XDEBUG_MODE=off');
error_reporting(E_ALL);
set_error_handler(static function (int $severity, string $message, string $file, int $line): never {
    throw new ErrorException($message, 0, $severity, $file, $line);
});

require_once dirname(__DIR__) . '/src/csvtrap.php';

$failures = csvtrap_self_test();

$eq = static function (string $name, string $expected, string $actual) use (&$failures): void {
    if ($expected !== $actual) {
        $failures[] = $name . "\n  expected: " . csvtrap_debug($expected) . "\n  actual:   " . csvtrap_debug($actual);
    }
};

$run = static function (array $args, ?string $stdin = null): array {
    $cmd = array_merge([PHP_BINARY, dirname(__DIR__) . '/csvtrap.php'], $args);
    $proc = proc_open($cmd, [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ], $pipes, dirname(__DIR__), ['XDEBUG_MODE' => 'off']);
    if (!is_resource($proc)) {
        throw new RuntimeException('Cannot start PHP');
    }
    fwrite($pipes[0], $stdin ?? '');
    fclose($pipes[0]);
    $stdout = stream_get_contents($pipes[1]);
    $stderr = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);

    return [proc_close($proc), $stdout === false ? '' : $stdout, $stderr === false ? '' : $stderr];
};

[$code, $out, $err] = $run(['--self-test']);
if ($code !== 0 || $out !== "ok\n") {
    $failures[] = "CLI self-test failed ($code): $out $err";
}

[$code, $out] = $run(['--version']);
if ($code !== 0 || !str_starts_with($out, 'csvtrap ')) {
    $failures[] = 'version failed: ' . $out;
}

[$code] = $run(['--nope']);
if ($code !== 2) {
    $failures[] = 'unknown option should exit 2';
}

[$code] = $run(['--help']);
if ($code !== 0) {
    $failures[] = 'help should exit 0';
}

$example = (string) file_get_contents(dirname(__DIR__) . '/examples/clients.csv');
$expected = (string) file_get_contents(dirname(__DIR__) . '/examples/expected.csv');
if (!str_ends_with($example, "\n")) {
    $example .= "\n";
}
if (!str_ends_with($expected, "\n")) {
    $expected .= "\n";
}
$eq('example library', $expected, csvtrap_fix($example)['output']);

[$code, $out, $err] = $run(['--file', dirname(__DIR__) . '/examples/clients.csv']);
if ($code !== 1 || !str_contains($out, '+237612345678') || !str_contains($out, 'Aucun fichier modifié')) {
    $failures[] = "dry-run report failed ($code): $out $err";
}
if (str_contains($out, "'+237")) {
    $failures[] = 'dry-run printed the neutralized file instead of the report';
}

[$code, $out] = $run(['--stdout', '--file', dirname(__DIR__) . '/examples/clients.csv']);
$eq('example stdout', $expected, $out);
if ($code !== 0) {
    $failures[] = "example stdout exit $code";
}
if ((string) file_get_contents(dirname(__DIR__) . '/examples/clients.csv') !== rtrim($example, "\n") . "\n" && (string) file_get_contents(dirname(__DIR__) . '/examples/clients.csv') !== $example) {
    $failures[] = 'stdout modified the example';
}

[$code, $out, $err] = $run(['--json', '--file', dirname(__DIR__) . '/examples/clients.csv']);
$payload = json_decode($out, true);
if ($code !== 1 || !is_array($payload) || ($payload['dangerous'] ?? 0) !== 3 || ($payload['delimiter'] ?? '') !== ';') {
    $failures[] = "json report failed ($code): $out $err";
}
$reasons = array_column($payload['findings'] ?? [], 'reason');
if ($reasons !== ['plus', 'minus', 'equals']) {
    $failures[] = 'json reasons: ' . implode(',', $reasons);
}

[$code, $out, $err] = $run(['--stdin'], $example);
$eq('stdin filter', $expected, $out);
if ($code !== 0 || !str_contains($err, 'neutralisée')) {
    $failures[] = "stdin failed ($code): $err";
}

$root = sys_get_temp_dir() . '/csvtrap-test-' . bin2hex(random_bytes(4));
mkdir($root . '/nested', 0777, true);
$sample = $root . '/nested/clients.csv';
file_put_contents($sample, $example);
file_put_contents($root . '/nested/clean.csv', "nom;montant\nAmina;-1500\n");
file_put_contents($root . '/skip.php', "<?php echo '=1+1';\n");
file_put_contents($root . '/note.txt', "telephone\n+237600000000\n");

[$code] = $run(['--file', $sample]);
if ($code !== 1 || file_get_contents($sample) !== $example) {
    $failures[] = 'file dry-run changed the file or the exit code';
}

[$code, $out, $err] = $run(['--apply', '--file', $sample]);
if ($code !== 0 || !str_contains($out, 'Sauvegarde')) {
    $failures[] = "apply failed ($code): $out $err";
}
$eq('applied content', $expected, (string) file_get_contents($sample));
$eq('backup content', $example, (string) file_get_contents($sample . '.csvtrap.bak'));

[$code] = $run(['--apply', '--file', $sample]);
if ($code !== 0) {
    $failures[] = 'second apply should stay clean';
}
$eq('backup kept', $example, (string) file_get_contents($sample . '.csvtrap.bak'));
$eq('second apply content', $expected, (string) file_get_contents($sample));

[$code, $out] = $run(['--dir', $root, '--ext', 'csv,txt']);
if ($code !== 1 || !str_contains($out, 'note.txt') || str_contains($out, 'skip.php')) {
    $failures[] = "dir dry-run failed ($code): $out";
}
if (file_get_contents($root . '/note.txt') !== "telephone\n+237600000000\n") {
    $failures[] = 'dir dry-run modified txt';
}
if (file_get_contents($root . '/nested/clean.csv') !== "nom;montant\nAmina;-1500\n") {
    $failures[] = 'clean csv was reported or changed';
}

[$code] = $run(['--dir', $root, '--ext', 'txt', '--apply']);
if ($code !== 0) {
    $failures[] = 'dir apply exit';
}
$eq('txt applied', "telephone\n'+237600000000\n", (string) file_get_contents($root . '/note.txt'));
if (file_get_contents($root . '/skip.php') !== "<?php echo '=1+1';\n") {
    $failures[] = 'php file was modified';
}
if (file_get_contents($root . '/nested/clean.csv') !== "nom;montant\nAmina;-1500\n") {
    $failures[] = 'clean csv changed during txt apply';
}

[$code] = $run(['--file', $root . '/missing.csv']);
if ($code !== 2) {
    $failures[] = 'missing file should exit 2';
}

[$code] = $run(['--apply', '--dir', '/']);
if ($code !== 2) {
    $failures[] = 'apply on / should be refused';
}

[$code] = $run(['--apply', '--stdout', '--file', $sample]);
if ($code !== 2) {
    $failures[] = 'apply+stdout should exit 2';
}

if ($failures === []) {
    echo "ok\n";
    exit(0);
}

fwrite(STDERR, count($failures) . " failure(s)\n\n" . implode("\n\n", $failures) . "\n");
exit(1);

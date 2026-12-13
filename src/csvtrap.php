<?php

declare(strict_types=1);

const CSVTRAP_VERSION = '1.0.0';
const CSVTRAP_MAX_BYTES = 33554432;

/**
 * @return array{
 *   ok: bool,
 *   error: ?string,
 *   delimiter: string,
 *   dangerous: int,
 *   changed: bool,
 *   output: string,
 *   findings: list<array{row: int, line: int, column: int, header: ?string, reason: string, preview: string}>
 * }
 */
function csvtrap_fix(string $csv, ?string $delimiter = null, bool $header = true): array
{
    $empty = [
        'ok' => false,
        'error' => null,
        'delimiter' => $delimiter ?? ',',
        'dangerous' => 0,
        'changed' => false,
        'output' => $csv,
        'findings' => [],
    ];

    if (strlen($csv) > CSVTRAP_MAX_BYTES) {
        $empty['error'] = 'fichier trop gros (max 32 Mo)';

        return $empty;
    }
    if (str_contains($csv, "\0")) {
        $empty['error'] = 'fichier binaire ignoré';

        return $empty;
    }

    $bom = '';
    $body = $csv;
    if (str_starts_with($csv, "\xEF\xBB\xBF")) {
        $bom = "\xEF\xBB\xBF";
        $body = substr($csv, 3);
    }

    if ($delimiter === null) {
        $delimiter = csvtrap_detect_delimiter($body);
    } else {
        $normalized = csvtrap_normalize_delimiter($delimiter);
        if ($normalized === null) {
            $empty['error'] = 'séparateur invalide (attendu , ; ou tab)';

            return $empty;
        }
        $delimiter = $normalized;
    }

    $rows = csvtrap_parse($body, $delimiter);
    $headers = [];
    if ($header && isset($rows[0])) {
        foreach ($rows[0]['cells'] as $index => $cell) {
            $headers[$index] = $cell['value'];
        }
    }

    $findings = [];
    $output = $bom;
    foreach ($rows as $rowIndex => $row) {
        foreach ($row['cells'] as $index => $cell) {
            if ($index > 0) {
                $output .= $delimiter;
            }
            $reason = csvtrap_risk($cell['value']);
            if ($reason === null) {
                $output .= $cell['raw'];
                continue;
            }
            $fixed = "'" . $cell['value'];
            $output .= csvtrap_encode_field($fixed, $delimiter);
            $findings[] = [
                'row' => $rowIndex + 1,
                'line' => $cell['line'],
                'column' => $index + 1,
                'header' => $headers[$index] ?? null,
                'reason' => $reason,
                'preview' => csvtrap_preview($cell['value']),
            ];
        }
        $output .= $row['eol'];
    }

    return [
        'ok' => true,
        'error' => null,
        'delimiter' => $delimiter,
        'dangerous' => count($findings),
        'changed' => $output !== $csv,
        'output' => $output,
        'findings' => $findings,
    ];
}

function csvtrap_normalize_delimiter(string $delimiter): ?string
{
    if ($delimiter === '\\t' || $delimiter === 'tab' || $delimiter === "\t") {
        return "\t";
    }
    if ($delimiter === ',' || $delimiter === ';') {
        return $delimiter;
    }

    return null;
}

function csvtrap_detect_delimiter(string $input): string
{
    $best = ',';
    $bestScore = -1;
    $sample = substr($input, 0, 65536);
    foreach ([',', ';', "\t"] as $candidate) {
        $rows = csvtrap_parse($sample, $candidate);
        $counts = [];
        $seen = 0;
        foreach ($rows as $row) {
            if ($seen++ >= 20) {
                break;
            }
            $width = count($row['cells']);
            if ($width < 2) {
                continue;
            }
            $counts[$width] = ($counts[$width] ?? 0) + 1;
        }
        $score = 0;
        if ($counts !== []) {
            arsort($counts);
            $width = (int) array_key_first($counts);
            $score = ($counts[$width] * 100) + $width;
        }
        if ($score > $bestScore) {
            $bestScore = $score;
            $best = $candidate;
        }
    }

    return $best;
}

/**
 * @return list<array{cells: list<array{value: string, raw: string, line: int}>, eol: string, line: int}>
 */
function csvtrap_parse(string $input, string $delimiter): array
{
    $length = strlen($input);
    $i = 0;
    $line = 1;
    $rows = [];

    while ($i < $length) {
        $cells = [];
        $rowLine = $line;
        $eol = '';
        while (true) {
            $start = $i;
            $startLine = $line;
            $value = '';
            if ($i < $length && $input[$i] === '"') {
                $i++;
                while ($i < $length) {
                    if ($input[$i] === '"') {
                        if ($i + 1 < $length && $input[$i + 1] === '"') {
                            $value .= '"';
                            $i += 2;
                            continue;
                        }
                        $i++;
                        break;
                    }
                    if ($input[$i] === "\r") {
                        $value .= "\r";
                        $i++;
                        if ($i < $length && $input[$i] === "\n") {
                            $value .= "\n";
                            $i++;
                        }
                        $line++;
                        continue;
                    }
                    if ($input[$i] === "\n") {
                        $value .= "\n";
                        $i++;
                        $line++;
                        continue;
                    }
                    $value .= $input[$i];
                    $i++;
                }
                while ($i < $length && $input[$i] !== $delimiter && $input[$i] !== "\n" && $input[$i] !== "\r") {
                    $value .= $input[$i];
                    $i++;
                }
            } else {
                while ($i < $length && $input[$i] !== $delimiter && $input[$i] !== "\n" && $input[$i] !== "\r") {
                    $value .= $input[$i];
                    $i++;
                }
            }

            $cells[] = [
                'value' => $value,
                'raw' => substr($input, $start, $i - $start),
                'line' => $startLine,
            ];

            if ($i >= $length) {
                break;
            }
            if ($input[$i] === $delimiter) {
                $i++;
                continue;
            }
            if ($input[$i] === "\r") {
                if ($i + 1 < $length && $input[$i + 1] === "\n") {
                    $eol = "\r\n";
                    $i += 2;
                } else {
                    $eol = "\r";
                    $i++;
                }
                $line++;
                break;
            }
            $eol = "\n";
            $i++;
            $line++;
            break;
        }

        $rows[] = [
            'cells' => $cells,
            'eol' => $eol,
            'line' => $rowLine,
        ];
    }

    return $rows;
}

function csvtrap_risk(string $value): ?string
{
    if ($value === '') {
        return null;
    }
    if ($value[0] === "\t") {
        return 'tab';
    }
    if ($value[0] === "\r") {
        return 'cr';
    }

    $trimmed = ltrim($value, " \t");
    if ($trimmed === '') {
        return null;
    }

    return match ($trimmed[0]) {
        '=' => 'equals',
        '@' => 'at',
        '+' => 'plus',
        '-' => csvtrap_is_safe_negative($trimmed) ? null : 'minus',
        default => null,
    };
}

function csvtrap_is_safe_negative(string $value): bool
{
    if ($value === '' || $value[0] !== '-') {
        return false;
    }
    $body = substr($value, 1);
    if ($body === '' || strlen($body) > 48) {
        return false;
    }

    $patterns = [
        '/^(?:\d+(?:[.,]\d+)?|\d+[.,]|[.,]\d+)(?:[eE][+-]?\d+)?$/',
        '/^\d{1,3}(?: \d{3})+(?:[.,]\d+)?$/',
        '/^\d{1,3}(?:\.\d{3})+(?:,\d+)?$/',
        '/^\d{1,3}(?:,\d{3})+(?:\.\d+)?$/',
    ];
    foreach ($patterns as $pattern) {
        if (preg_match($pattern, $body) === 1) {
            return true;
        }
    }

    return false;
}

function csvtrap_encode_field(string $value, string $delimiter): string
{
    $quote = str_contains($value, '"')
        || str_contains($value, $delimiter)
        || str_contains($value, "\n")
        || str_contains($value, "\r")
        || str_starts_with($value, ' ')
        || str_ends_with($value, ' ');
    if (!$quote) {
        return $value;
    }

    return '"' . str_replace('"', '""', $value) . '"';
}

function csvtrap_preview(string $value): string
{
    $flat = str_replace(["\r\n", "\r", "\n", "\t"], ['\\n', '\\n', '\\n', '\\t'], $value);
    if (preg_match('/\A.{0,117}/us', $flat, $match) !== 1) {
        $cut = strlen($flat) > 117 ? substr($flat, 0, 117) . '...' : $flat;

        return $cut;
    }
    if ($match[0] === $flat) {
        return $flat;
    }

    return $match[0] . '...';
}

function csvtrap_debug(string $value): string
{
    return str_replace(["\r", "\n", "\t"], ['\\r', '\\n', '\\t'], $value);
}

/**
 * @param array{ok: bool, error: ?string, delimiter: string, dangerous: int, findings: list<array{row: int, line: int, column: int, header: ?string, reason: string, preview: string}>} $result
 */
function csvtrap_report(array $result, bool $applied, ?string $backup): string
{
    if (!$result['ok']) {
        return 'csvtrap: ' . ($result['error'] ?? 'erreur') . "\n";
    }
    $count = $result['dangerous'];
    if ($count === 0) {
        return "csvtrap: rien à neutraliser\n";
    }

    $separator = $result['delimiter'] === "\t" ? 'TAB' : $result['delimiter'];
    $label = $count . ' cellule' . ($count > 1 ? 's' : '') . ' dangereuse' . ($count > 1 ? 's' : '');
    $lines = ["csvtrap: {$label}, séparateur « {$separator} »", ''];
    $shown = 0;
    foreach ($result['findings'] as $finding) {
        if ($shown >= 40) {
            $lines[] = '  … ' . ($count - $shown) . ' de plus';
            break;
        }
        $name = $finding['header'];
        $column = ($name !== null && $name !== '') ? $name : (string) $finding['column'];
        $symbol = match ($finding['reason']) {
            'equals' => '=',
            'plus' => '+',
            'minus' => '-',
            'at' => '@',
            'tab' => 'tab',
            'cr' => 'cr',
            default => $finding['reason'],
        };
        $lines[] = '  ligne ' . $finding['line'] . ', colonne ' . $column . ' (' . $symbol . '): ' . $finding['preview'];
        $shown++;
    }
    $lines[] = '';
    if ($applied) {
        $lines[] = 'Fichier réécrit.' . ($backup !== null ? ' Sauvegarde : ' . $backup : '');
    } else {
        $lines[] = 'Aucun fichier modifié. Relance avec --stdout ou --apply.';
    }

    return implode("\n", $lines) . "\n";
}

/**
 * @return array<string, mixed>
 */
function csvtrap_public_report(array $result): array
{
    return [
        'ok' => $result['ok'],
        'error' => $result['error'],
        'delimiter' => $result['delimiter'] === "\t" ? 'tab' : $result['delimiter'],
        'dangerous' => $result['dangerous'],
        'changed' => $result['changed'],
        'findings' => $result['findings'],
    ];
}

function csvtrap_help(): string
{
    return <<<TXT
csvtrap — le +237 de l'export ne doit pas devenir une formule Excel.

Usage :
  php csvtrap.php <fichier>
  php csvtrap.php --file export.csv --stdout
  php csvtrap.php --file export.csv --apply
  php csvtrap.php --stdin < export.csv
  php csvtrap.php --dir ./exports --ext csv,txt

Sans --apply, rien n'est écrit. Le code 1 veut dire « des cellules sont dangereuses ».
--apply préfixe = + - @ tab et CR avec une apostrophe, et garde l'original dans *.csvtrap.bak.
Les montants négatifs (-1500, -12,50) ne bougent pas. Les numéros +237… sont protégés.

Options :
  --stdout          écrit le CSV neutralisé sur la sortie standard
  --apply           réécrit le fichier (une sauvegarde, jamais écrasée)
  --json            rapport machine sur stdout
  --stdin           lit le CSV sur l'entrée standard
  --delimiter=,|;|tab
  --no-header       la première ligne n'est pas un en-tête
  --dir DIR         parcourt un dossier (pas la racine /)
  --ext csv,txt     extensions pour --dir
  --self-test       rejoue les cas connus
  --version
  -h, --help

TXT;
}

function csvtrap_main(array $argv): int
{
    $file = null;
    $dir = null;
    $stdin = false;
    $stdout = false;
    $apply = false;
    $json = false;
    $self = false;
    $header = true;
    $delimiter = null;
    $ext = 'csv';
    $positionals = [];

    $args = array_slice($argv, 1);
    $count = count($args);
    for ($i = 0; $i < $count; $i++) {
        $arg = $args[$i];
        if ($arg === '--self-test') {
            $self = true;
            continue;
        }
        if ($arg === '--version') {
            echo 'csvtrap ' . CSVTRAP_VERSION . "\n";

            return 0;
        }
        if ($arg === '-h' || $arg === '--help') {
            echo csvtrap_help();

            return 0;
        }
        if ($arg === '--stdin') {
            $stdin = true;
            continue;
        }
        if ($arg === '--stdout') {
            $stdout = true;
            continue;
        }
        if ($arg === '--apply') {
            $apply = true;
            continue;
        }
        if ($arg === '--json') {
            $json = true;
            continue;
        }
        if ($arg === '--no-header') {
            $header = false;
            continue;
        }
        if ($arg === '--file' || $arg === '--dir' || $arg === '--ext' || $arg === '--delimiter') {
            if (!isset($args[$i + 1]) || str_starts_with($args[$i + 1], '-')) {
                fwrite(STDERR, "csvtrap: {$arg} attend une valeur\n");

                return 2;
            }
            $value = $args[++$i];
            if ($arg === '--file') {
                $file = $value;
            } elseif ($arg === '--dir') {
                $dir = $value;
            } elseif ($arg === '--ext') {
                $ext = $value;
            } else {
                $delimiter = $value;
            }
            continue;
        }
        if (str_starts_with($arg, '--file=')) {
            $file = substr($arg, 7);
            continue;
        }
        if (str_starts_with($arg, '--dir=')) {
            $dir = substr($arg, 6);
            continue;
        }
        if (str_starts_with($arg, '--ext=')) {
            $ext = substr($arg, 6);
            continue;
        }
        if (str_starts_with($arg, '--delimiter=')) {
            $delimiter = substr($arg, 12);
            continue;
        }
        if (str_starts_with($arg, '-')) {
            fwrite(STDERR, "csvtrap: option inconnue {$arg}\n");

            return 2;
        }
        $positionals[] = $arg;
    }

    if ($self) {
        $failures = csvtrap_self_test();
        if ($failures === []) {
            echo "ok\n";

            return 0;
        }
        fwrite(STDERR, count($failures) . " failure(s)\n\n" . implode("\n\n", $failures) . "\n");

        return 1;
    }

    if (count($positionals) > 1) {
        fwrite(STDERR, "csvtrap: un seul chemin attendu\n");

        return 2;
    }
    if (isset($positionals[0])) {
        if ($file !== null || $dir !== null) {
            fwrite(STDERR, "csvtrap: --file et --dir ne se cumulent pas avec un chemin\n");

            return 2;
        }
        if (is_dir($positionals[0])) {
            $dir = $positionals[0];
        } else {
            $file = $positionals[0];
        }
    }

    if ($apply && $stdout) {
        fwrite(STDERR, "csvtrap: --apply et --stdout ne se cumulent pas\n");

        return 2;
    }
    if ($file !== null && $dir !== null) {
        fwrite(STDERR, "csvtrap: --file et --dir ne se cumulent pas\n");

        return 2;
    }
    if ($delimiter !== null && csvtrap_normalize_delimiter($delimiter) === null) {
        fwrite(STDERR, "csvtrap: séparateur invalide (attendu , ; ou tab)\n");

        return 2;
    }

    if ($file === null && $dir === null && !$stdin) {
        if (stream_isatty(STDIN)) {
            echo csvtrap_help();

            return 2;
        }
        $stdin = true;
        if (!$json) {
            $stdout = true;
        }
    }

    if ($stdin) {
        if ($apply) {
            fwrite(STDERR, "csvtrap: --apply a besoin d'un fichier\n");

            return 2;
        }
        $raw = stream_get_contents(STDIN);
        if ($raw === false) {
            fwrite(STDERR, "csvtrap: lecture stdin impossible\n");

            return 2;
        }
        $result = csvtrap_fix($raw, $delimiter, $header);
        if (!$result['ok']) {
            fwrite(STDERR, csvtrap_report($result, false, null));

            return 2;
        }
        if ($json && !$stdout) {
            echo json_encode(csvtrap_public_report($result), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT) . "\n";

            return $result['dangerous'] > 0 ? 1 : 0;
        }
        echo $result['output'];
        if ($result['dangerous'] > 0) {
            fwrite(STDERR, 'csvtrap: ' . $result['dangerous'] . " cellule(s) neutralisée(s)\n");
        }

        return 0;
    }

    if ($dir !== null) {
        return csvtrap_run_dir($dir, $ext, $delimiter, $header, $apply, $stdout, $json);
    }

    return csvtrap_run_file((string) $file, $delimiter, $header, $apply, $stdout, $json);
}

function csvtrap_run_file(string $path, ?string $delimiter, bool $header, bool $apply, bool $stdout, bool $json): int
{
    $read = csvtrap_read($path);
    if ($read['error'] !== null) {
        fwrite(STDERR, 'csvtrap: ' . $read['error'] . "\n");

        return 2;
    }
    $result = csvtrap_fix($read['contents'], $delimiter, $header);
    if (!$result['ok']) {
        fwrite(STDERR, 'csvtrap: ' . $path . ': ' . $result['error'] . "\n");

        return 2;
    }
    if ($stdout) {
        echo $result['output'];

        return 0;
    }
    if ($apply) {
        if ($result['changed']) {
            $written = csvtrap_write($path, $read['contents'], $result['output']);
            if ($written['error'] !== null) {
                fwrite(STDERR, 'csvtrap: ' . $written['error'] . "\n");

                return 2;
            }
            if ($json) {
                $payload = csvtrap_public_report($result);
                $payload['applied'] = true;
                $payload['backup'] = $written['backup'];
                echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT) . "\n";
            } else {
                echo csvtrap_report($result, true, $written['backup']);
            }

            return 0;
        }
    }
    if ($json) {
        echo json_encode(csvtrap_public_report($result), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT) . "\n";
    } else {
        echo csvtrap_report($result, false, null);
    }

    return $result['dangerous'] > 0 ? 1 : 0;
}

function csvtrap_run_dir(string $dir, string $ext, ?string $delimiter, bool $header, bool $apply, bool $stdout, bool $json): int
{
    if ($stdout) {
        fwrite(STDERR, "csvtrap: --stdout ne s'utilise pas avec --dir\n");

        return 2;
    }
    $real = realpath($dir);
    if ($real === false || !is_dir($real)) {
        fwrite(STDERR, "csvtrap: dossier introuvable {$dir}\n");

        return 2;
    }
    if ($real === '/' || $real === DIRECTORY_SEPARATOR) {
        fwrite(STDERR, "csvtrap: refus de parcourir /\n");

        return 2;
    }
    $files = csvtrap_collect($real, $ext);
    $reports = [];
    $dirty = 0;
    foreach ($files as $path) {
        $read = csvtrap_read($path);
        if ($read['error'] !== null) {
            fwrite(STDERR, 'csvtrap: ' . $read['error'] . "\n");

            return 2;
        }
        $result = csvtrap_fix($read['contents'], $delimiter, $header);
        if (!$result['ok']) {
            fwrite(STDERR, 'csvtrap: ' . $path . ': ' . $result['error'] . "\n");
            continue;
        }
        if ($result['dangerous'] === 0) {
            continue;
        }
        $dirty++;
        $backup = null;
        if ($apply && $result['changed']) {
            $written = csvtrap_write($path, $read['contents'], $result['output']);
            if ($written['error'] !== null) {
                fwrite(STDERR, 'csvtrap: ' . $written['error'] . "\n");

                return 2;
            }
            $backup = $written['backup'];
        }
        $reports[] = [
            'file' => $path,
            'dangerous' => $result['dangerous'],
            'backup' => $backup,
            'findings' => $result['findings'],
            'delimiter' => $result['delimiter'],
        ];
    }

    if ($json) {
        echo json_encode([
            'ok' => true,
            'files' => count($files),
            'dirty' => $dirty,
            'applied' => $apply,
            'reports' => $reports,
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT) . "\n";
    } elseif ($dirty === 0) {
        echo "csvtrap: rien à neutraliser\n";
    } else {
        echo 'csvtrap: ' . $dirty . ' fichier' . ($dirty > 1 ? 's' : '') . " à neutraliser\n\n";
        foreach ($reports as $report) {
            echo $report['file'] . "\n";
            echo csvtrap_report([
                'ok' => true,
                'error' => null,
                'delimiter' => $report['delimiter'],
                'dangerous' => $report['dangerous'],
                'findings' => $report['findings'],
            ], $apply, $report['backup']);
        }
    }

    if ($apply) {
        return 0;
    }

    return $dirty > 0 ? 1 : 0;
}

/**
 * @return array{contents: string, error: ?string}
 */
function csvtrap_read(string $path): array
{
    if (!is_file($path) || !is_readable($path)) {
        return ['contents' => '', 'error' => "fichier introuvable {$path}"];
    }
    $size = filesize($path);
    if ($size !== false && $size > CSVTRAP_MAX_BYTES) {
        return ['contents' => '', 'error' => "fichier trop gros {$path}"];
    }
    $contents = file_get_contents($path);
    if ($contents === false) {
        return ['contents' => '', 'error' => "lecture impossible {$path}"];
    }

    return ['contents' => $contents, 'error' => null];
}

/**
 * @return array{backup: ?string, error: ?string}
 */
function csvtrap_write(string $path, string $original, string $output): array
{
    $directory = dirname($path);
    if ($directory === '/' || $directory === '\\' || $directory === '.') {
        $realDir = realpath($directory);
        if ($realDir === '/' || $realDir === DIRECTORY_SEPARATOR) {
            return ['backup' => null, 'error' => 'refus d\'écrire à la racine'];
        }
    }
    $backup = $path . '.csvtrap.bak';
    if (!is_file($backup)) {
        if (file_put_contents($backup, $original) === false) {
            return ['backup' => null, 'error' => "sauvegarde impossible {$backup}"];
        }
    }
    $tmp = $path . '.csvtrap.tmp';
    if (file_put_contents($tmp, $output) === false) {
        return ['backup' => $backup, 'error' => "écriture impossible {$tmp}"];
    }
    if (!rename($tmp, $path)) {
        @unlink($tmp);

        return ['backup' => $backup, 'error' => "remplacement impossible {$path}"];
    }

    return ['backup' => $backup, 'error' => null];
}

/**
 * @return list<string>
 */
function csvtrap_collect(string $dir, string $exts): array
{
    $allow = [];
    foreach (preg_split('/\s*,\s*/', strtolower($exts)) ?: [] as $ext) {
        if ($ext !== '') {
            $allow[$ext] = true;
        }
    }
    if ($allow === []) {
        $allow = ['csv' => true];
    }
    $files = [];
    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::LEAVES_ONLY,
        RecursiveIteratorIterator::CATCH_GET_CHILD
    );
    foreach ($iterator as $file) {
        if (!$file instanceof SplFileInfo || !$file->isFile()) {
            continue;
        }
        $path = $file->getPathname();
        $base = $file->getBasename();
        if (str_starts_with($base, '.')) {
            continue;
        }
        if (str_contains($path, DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR)) {
            continue;
        }
        if (str_contains($path, DIRECTORY_SEPARATOR . 'node_modules' . DIRECTORY_SEPARATOR)) {
            continue;
        }
        $ext = strtolower($file->getExtension());
        if (!isset($allow[$ext])) {
            continue;
        }
        $files[] = $path;
    }
    sort($files);

    return $files;
}

/**
 * @return list<string>
 */
function csvtrap_self_test(): array
{
    $failures = [];
    $eq = static function (string $name, string $expected, string $actual) use (&$failures): void {
        if ($expected !== $actual) {
            $failures[] = $name . "\n  expected: " . csvtrap_debug($expected) . "\n  actual:   " . csvtrap_debug($actual);
        }
    };
    $fix = static function (string $csv, ?string $delimiter = null) use (&$failures): array {
        $result = csvtrap_fix($csv, $delimiter, true);
        if (!$result['ok']) {
            $failures[] = 'fix error: ' . $result['error'];
        }

        return $result;
    };

    $phone = $fix("nom;telephone;montant\nAmina;+237612345678;-1500\n");
    $eq('phone and amount', "nom;telephone;montant\nAmina;'+237612345678;-1500\n", $phone['output']);
    if (($phone['findings'][0]['reason'] ?? '') !== 'plus' || ($phone['findings'][0]['header'] ?? '') !== 'telephone') {
        $failures[] = 'phone finding not tagged';
    }
    if (count($phone['findings']) !== 1) {
        $failures[] = 'negative amount was flagged';
    }

    $negatives = ["-1500", "-12.50", "-12,50", "-.5", "-0.5", "-1.5e-2", "-1E+10", "-1.234,56", "-1 234", "-1,234.56", "-1."];
    foreach ($negatives as $number) {
        if (csvtrap_risk($number) !== null) {
            $failures[] = "safe negative flagged: {$number}";
        }
    }
    $formulas = ["=1+1", "+1+1", "+237612345678", "-1+2", "@SUM(A1)", " =1+1", "\t=1+1", "\r=1+1", "-cmd", "--1"];
    $expectedReasons = ['equals', 'plus', 'plus', 'minus', 'at', 'equals', 'tab', 'cr', 'minus', 'minus'];
    foreach ($formulas as $index => $formula) {
        $reason = csvtrap_risk($formula);
        if ($reason !== $expectedReasons[$index]) {
            $failures[] = "risk {$formula}: " . var_export($reason, true) . " !== {$expectedReasons[$index]}";
        }
    }
    if (csvtrap_risk('total=1+1') !== null || csvtrap_risk('Yaoundé') !== null || csvtrap_risk('') !== null) {
        $failures[] = 'safe text was flagged';
    }

    $hyper = $fix("nom;note\nAmina;\"=HYPERLINK(\"\"https://example.com\"\")\"\n");
    $eq(
        'hyperlink',
        "nom;note\nAmina;\"'=HYPERLINK(\"\"https://example.com\"\")\"\n",
        $hyper['output']
    );

    $comma = "name,note\nAmina,\"hello, world\"\n";
    $clean = $fix($comma);
    $eq('quoted comma untouched', $comma, $clean['output']);
    if ($clean['changed'] || $clean['delimiter'] !== ',') {
        $failures[] = 'comma file detected wrong: ' . $clean['delimiter'];
    }

    $semi = "nom;note\nAmina;déjà payé\n";
    $semiResult = $fix($semi);
    $eq('semicolon utf8 untouched', $semi, $semiResult['output']);
    if ($semiResult['delimiter'] !== ';') {
        $failures[] = 'semicolon not detected';
    }

    $crlf = "nom;tel\r\nAmina;+237\r\n";
    $eq('crlf preserved', "nom;tel\r\nAmina;'+237\r\n", $fix($crlf)['output']);

    $bom = "\xEF\xBB\xBF" . "a,b\n1,2\n";
    $eq('bom preserved', $bom, $fix($bom)['output']);

    $quotedNl = "nom;note\nAmina;\"ligne1\nligne2\"\n";
    $eq('quoted newline untouched', $quotedNl, $fix($quotedNl)['output']);

    $once = $fix("a\n=1+1\n");
    $twice = $fix($once['output']);
    $eq('idempotent', $once['output'], $twice['output']);
    if ($twice['dangerous'] !== 0) {
        $failures[] = 'second pass still dangerous';
    }

    $spaced = $fix("name,note\nAmina, =1+1\n");
    $eq('leading space formula', "name,note\nAmina,' =1+1\n", $spaced['output']);

    $middle = $fix("name,note\nAmina,total=1+1\n");
    $eq('equals in the middle', "name,note\nAmina,total=1+1\n", $middle['output']);

    $noHeader = csvtrap_fix("=1+1\n", null, false);
    $finding = $noHeader['findings'][0] ?? null;
    if (!is_array($finding) || $finding['header'] !== null || $finding['row'] !== 1) {
        $failures[] = 'no-header metadata wrong';
    }

    if (csvtrap_fix("ok\n", 'pipe')['ok'] !== false) {
        $failures[] = 'bad delimiter should fail';
    }
    if (csvtrap_fix("a\0b\n")['ok'] !== false) {
        $failures[] = 'NUL should fail';
    }

    $forced = csvtrap_fix("a,b;c\n1,2;3\n", ';', true);
    if ($forced['delimiter'] !== ';' || $forced['dangerous'] !== 0) {
        $failures[] = 'forced semicolon failed';
    }

    return $failures;
}

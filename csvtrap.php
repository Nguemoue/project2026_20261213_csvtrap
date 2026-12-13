#!/usr/bin/env php
<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "csvtrap is a CLI tool\n");
    exit(2);
}

require_once __DIR__ . '/src/csvtrap.php';

exit(csvtrap_main($argv));

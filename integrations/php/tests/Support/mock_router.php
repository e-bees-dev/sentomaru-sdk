<?php

declare(strict_types=1);

// Router do `php -S` que faz de Sentomaru falso. Controle por arquivo (MOCK_DIR): scenario.json diz a resposta
// ({status, json|raw, headers, sleepMs, location}); cada requisição recebida é anexada a seen.jsonl.

$dir = getenv('MOCK_DIR');
if ($dir === false || $dir === '') {
    http_response_code(500);
    exit;
}
$body = file_get_contents('php://input');
$seen = [
    'method' => $_SERVER['REQUEST_METHOD'],
    'url' => $_SERVER['REQUEST_URI'],
    'headers' => array_change_key_case(getallheaders(), CASE_LOWER),
    'body' => $body,
];
file_put_contents($dir . '/seen.jsonl', json_encode($seen, JSON_UNESCAPED_SLASHES) . "\n", FILE_APPEND | LOCK_EX);
$scenario = json_decode((string) @file_get_contents($dir . '/scenario.json'), true) ?: [];
if (!empty($scenario['sleepMs'])) {
    usleep((int) $scenario['sleepMs'] * 1000);
}
http_response_code((int) ($scenario['status'] ?? 200));
foreach (($scenario['headers'] ?? []) as $name => $value) {
    header($name . ': ' . $value);
}
if (isset($scenario['raw'])) {
    echo $scenario['raw'];
} elseif (array_key_exists('json', $scenario)) {
    header('Content-Type: application/json');
    echo json_encode($scenario['json']);
} else {
    echo '{}';
}

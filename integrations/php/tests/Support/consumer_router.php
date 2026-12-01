<?php

declare(strict_types=1);

// Router do `php -S` que faz de backend do CONSUMIDOR: monta uma requisição PSR-7 (Nyholm) a partir do SAPI, passa pelos middlewares PSR-15
// do adaptador e responde. É o caminho real do corpo cru (php://input) e do request-target cru ($_SERVER['REQUEST_URI']).

require __DIR__ . '/../../vendor/autoload.php';

use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Sentomaru\Adapter\Psr15\RelayMiddleware;
use Sentomaru\Adapter\Psr15\SentomaruMiddleware;
use Sentomaru\Adapter\Route;
use Sentomaru\Adapter\Sentomaru;
use Sentomaru\Adapter\Logger;

$factory = new Psr17Factory();
$logFile = getenv('MOCK_DIR') . '/consumer.log';
$logger = new class($logFile) implements Logger {
    public function __construct(private string $file)
    {
    }

    public function info(string $message): void
    {
        file_put_contents($this->file, "info: {$message}\n", FILE_APPEND);
    }

    public function warn(string $message): void
    {
        file_put_contents($this->file, "warn: {$message}\n", FILE_APPEND);
    }

    public function error(string $message): void
    {
        file_put_contents($this->file, "error: {$message}\n", FILE_APPEND);
    }
};

$sentomaru = Sentomaru::create([
    'environment' => 'development',
    'baseAddress' => getenv('SENTOMARU_URL'),
    'publicBaseUrl' => 'https://consumer.example',
    'org' => 'org-a', 'app' => 'app-a', 'env' => 'hml',
    'workloadToken' => 'synthetic-workload-token-for-tests',
    'authorizeCaller' => static fn (array $caller, $request) => null,
    'logger' => $logger,
]);

$headers = [];
foreach (getallheaders() as $name => $value) {
    $headers[$name] = $value;
}
$request = new ServerRequest(
    $_SERVER['REQUEST_METHOD'],
    'http://' . ($_SERVER['HTTP_HOST'] ?? 'localhost') . $_SERVER['REQUEST_URI'],
    $headers,
    (string) file_get_contents('php://input'),
    '1.1',
    $_SERVER,
);
if (isset($headers['X-Test-User'])) {
    $request = $request->withAttribute(SentomaruMiddleware::PRINCIPAL_ATTRIBUTE, ['sub' => $headers['X-Test-User'], 'tenant' => 'tenant-1']);
}

$ok = new class($factory) implements RequestHandlerInterface {
    public function __construct(private Psr17Factory $f)
    {
    }

    public function handle(ServerRequestInterface $r): ResponseInterface
    {
        $status = (int) ($r->getHeaderLine('X-Force-Status') ?: 200);
        $response = $this->f->createResponse($status);
        $response->getBody()->write(json_encode(['ran' => true, 'bodyLength' => strlen((string) $r->getBody()), 'bodySha256' => hash('sha256', (string) $r->getBody())]));

        return $response;
    }
};

$path = explode('?', $_SERVER['REQUEST_URI'], 2)[0];
$stack = static function (ServerRequestInterface $r) use ($ok, $sentomaru, $factory, $path): ResponseInterface {
    $relay = new RelayMiddleware($sentomaru, $factory, $factory, '/integrity');
    $protect = new SentomaruMiddleware($sentomaru, new Route('submit'), $factory, $factory);
    $notFound = new class($factory) implements RequestHandlerInterface {
        public function __construct(private Psr17Factory $f)
        {
        }

        public function handle(ServerRequestInterface $r): ResponseInterface
        {
            return $this->f->createResponse(404);
        }
    };
    $routed = new class($ok, $notFound, $protect, $path) implements RequestHandlerInterface {
        public function __construct(private $ok, private $nf, private $protect, private string $path)
        {
        }

        public function handle(ServerRequestInterface $r): ResponseInterface
        {
            return str_starts_with($this->path, '/orders') ? $this->protect->process($r, $this->ok) : $this->nf->handle($r);
        }
    };

    return $relay->process($r, $routed);
};

$response = $stack($request);
http_response_code($response->getStatusCode());
foreach ($response->getHeaders() as $name => $values) {
    foreach ($values as $value) {
        header("{$name}: {$value}", false);
    }
}
echo $response->getBody();

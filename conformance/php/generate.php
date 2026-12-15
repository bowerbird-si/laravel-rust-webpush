<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

if (!function_exists('config')) {
    function config(mixed $key = null, mixed $default = null): mixed
    {
        $repo = \Illuminate\Container\Container::getInstance()->make('config');
        if ($key === null) {
            return $repo;
        }
        if (is_array($key)) {
            $repo->set($key);
            return null;
        }
        return $repo->get($key, $default);
    }
}

use Base64Url\Base64Url;
use Composer\InstalledVersions;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\Response;
use Illuminate\Config\Repository as ConfigRepository;
use Illuminate\Container\Container;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Events\Dispatcher;
use Illuminate\Notifications\Notifiable;
use Illuminate\Notifications\Notification as LaravelNotification;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Facade;
use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\ECKey;
use Minishlink\WebPush\ContentEncoding;
use Minishlink\WebPush\Encryption;
use Minishlink\WebPush\MessageSentReport;
use Minishlink\WebPush\Subscription;
use Minishlink\WebPush\Utils;
use Minishlink\WebPush\VAPID;
use Minishlink\WebPush\WebPush;
use NotificationChannels\WebPush\DeclarativeWebPushMessage;
use NotificationChannels\WebPush\Events\NotificationFailed;
use NotificationChannels\WebPush\Events\NotificationSent;
use NotificationChannels\WebPush\Exceptions\MessageValidationFailed;
use NotificationChannels\WebPush\HasPushSubscriptions;
use NotificationChannels\WebPush\PushSubscription;
use NotificationChannels\WebPush\ReportHandler;
use NotificationChannels\WebPush\WebPushChannel;
use NotificationChannels\WebPush\WebPushMessage;
use NotificationChannels\WebPush\WebPushMessageInterface;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

$root = dirname(__DIR__, 2);
$fixturesDir = $root . '/conformance/fixtures';
if (!is_dir($fixturesDir)) {
    mkdir($fixturesDir, 0777, true);
}

// Clear VAPID_* / WEBPUSH_* / DB_* environment variables so config defaults are pure.
foreach (array_keys($_ENV) as $key) {
    $k = (string) $key;
    if (str_starts_with($k, 'VAPID_') || str_starts_with($k, 'WEBPUSH_') || $k === 'DB_CONNECTION') {
        unset($_ENV[$k]);
        putenv($k);
    }
}
foreach (array_keys($_SERVER) as $key) {
    $k = (string) $key;
    if (str_starts_with($k, 'VAPID_') || str_starts_with($k, 'WEBPUSH_') || $k === 'DB_CONNECTION') {
        unset($_SERVER[$k]);
    }
}

$writeJson = static function (string $path, array $data): void {
    $encoded = json_encode(
        $data,
        JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
    );
    file_put_contents($path, $encoded . "\n");
};

// ---------------------------------------------------------------------------
// Synthetic keys & published RFC 8291 / RFC 8292 test material (never real)
// ---------------------------------------------------------------------------

// Published RFC 8291 Appendix A key material
$rfc8291UaPublicB64 = 'BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4';
$rfc8291AuthB64 = 'BTBZMqHH6r4Tts7J_aSIgg';
$rfc8291AsPublicB64 = 'BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8';
$rfc8291AsPrivateB64 = 'yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw';
$rfc8291SaltB64 = 'DGv6ra1nlYgDCS1FRnbzlw';

$asPublicRaw = Base64Url::decode($rfc8291AsPublicB64);
[$asX, $asY] = Utils::unserializePublicKey($asPublicRaw);
$asJwk = new JWK([
    'kty' => 'EC',
    'crv' => 'P-256',
    'd' => $rfc8291AsPrivateB64,
    'x' => Base64Url::encode($asX),
    'y' => Base64Url::encode($asY),
]);
$asPem = ECKey::convertPrivateKeyToPEM($asJwk);

// Published minishlink/web-push VAPIDTest.php synthetic keypair
$vapidPublicB64 = 'BA6jvk34k6YjElHQ6S0oZwmrsqHdCNajxcod6KJnI77Dagikfb--O_kYXcR2eflRz6l3PcI2r8fPCH3BElLQHDk';
$vapidPrivateB64 = '-3CdhFOqjzixgAbUSa0Zv9zi-dwDVmWO7672aBxSFPQ';

// ---------------------------------------------------------------------------
// Helper mock PSR-18 HTTP client (never makes real network calls)
// ---------------------------------------------------------------------------

final class MockTransportException extends RuntimeException implements ClientExceptionInterface {}

final class MockPushClient implements ClientInterface
{
    /** @var array<int, array<string, mixed>> */
    public array $captured = [];

    /** @var array<int, ResponseInterface|Throwable> */
    private array $responses;

    /**
     * @param array<int, ResponseInterface|Throwable> $responses
     */
    public function __construct(array $responses)
    {
        $this->responses = array_values($responses);
    }

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $headers = [];
        foreach ($request->getHeaders() as $name => $values) {
            $headers[$name] = implode(', ', $values);
        }
        ksort($headers);

        $body = (string) $request->getBody();
        $this->captured[] = [
            'method' => $request->getMethod(),
            'uri' => (string) $request->getUri(),
            'headers' => $headers,
            'body_length' => strlen($body),
        ];

        $next = array_shift($this->responses);
        if ($next instanceof Throwable) {
            throw $next;
        }
        if ($next instanceof ResponseInterface) {
            return $next;
        }

        return new Response(201, [], '');
    }
}

// ---------------------------------------------------------------------------
// 1. Encryption fixtures (conformance/fixtures/encryption.json)
// ---------------------------------------------------------------------------

$encryptionCases = [];

// Constants & automatic padding validation
$encryptionCases[] = [
    'id' => 'encryption-constants',
    'kind' => 'constants',
    'expected' => [
        'max_payload_length' => Encryption::MAX_PAYLOAD_LENGTH,
        'max_compatibility_payload_length' => Encryption::MAX_COMPATIBILITY_PAYLOAD_LENGTH,
    ],
];

// Padding cases (aes128gcm & aesgcm)
$padInputs = [
    ['pad-aes128gcm-unpadded', 'When I grow up, I want to be a watermelon', 0, ContentEncoding::aes128gcm],
    ['pad-aes128gcm-empty-unpadded', '', 0, ContentEncoding::aes128gcm],
    ['pad-aes128gcm-empty-padded-16', '', 16, ContentEncoding::aes128gcm],
    ['pad-aes128gcm-utf8-unpadded', 'testé', 0, ContentEncoding::aes128gcm],
    ['pad-aes128gcm-utf8-padded-16', 'testé', 16, ContentEncoding::aes128gcm],
    ['pad-aes128gcm-exact-max', 'abcdef', 6, ContentEncoding::aes128gcm],
    ['pad-aes128gcm-over-max', 'abcdef', 4, ContentEncoding::aes128gcm],
    ['pad-aes128gcm-compat-2820', 'hello', Encryption::MAX_COMPATIBILITY_PAYLOAD_LENGTH, ContentEncoding::aes128gcm],
    ['pad-aes128gcm-max-4078', str_repeat('a', Encryption::MAX_PAYLOAD_LENGTH), Encryption::MAX_PAYLOAD_LENGTH, ContentEncoding::aes128gcm],
    ['pad-aesgcm-utf8-0', 'testé', 0, ContentEncoding::aesgcm],
    ['pad-aesgcm-utf8-6', 'testé', 6, ContentEncoding::aesgcm],
    ['pad-aesgcm-utf8-7', 'testé', 7, ContentEncoding::aesgcm],
    ['pad-aesgcm-compat-2820', 'testé', Encryption::MAX_COMPATIBILITY_PAYLOAD_LENGTH, ContentEncoding::aesgcm],
    ['pad-aesgcm-max-4078', str_repeat('test', 1019) . 'te', Encryption::MAX_PAYLOAD_LENGTH, ContentEncoding::aesgcm],
];

foreach ($padInputs as [$id, $payload, $maxLen, $encoding]) {
    $padded = Encryption::padPayload($payload, $maxLen, $encoding);
    $encryptionCases[] = [
        'id' => $id,
        'kind' => 'pad_payload',
        'input' => [
            'payload' => $payload,
            'max_length_to_pad' => $maxLen,
            'content_encoding' => $encoding->value,
        ],
        'expected' => [
            'padded_length' => Utils::safeStrlen($padded),
            'padded_b64' => Base64Url::encode($padded),
        ],
    ];
}

// Deterministic encryption cases (RFC 8291 Appendix A + synthetic aes128gcm & aesgcm)
$encInputs = [
    ['encrypt-rfc8291-appendix-a', 'When I grow up, I want to be a watermelon', 0, ContentEncoding::aes128gcm],
    ['encrypt-aes128gcm-empty', '', 0, ContentEncoding::aes128gcm],
    ['encrypt-aes128gcm-utf8-padded-64', 'Hello WebPush 🌍 café', 64, ContentEncoding::aes128gcm],
    ['encrypt-aes128gcm-compat-2820', '{"title":"Order shipped","body":"Package on the way"}', Encryption::MAX_COMPATIBILITY_PAYLOAD_LENGTH, ContentEncoding::aes128gcm],
    ['encrypt-aes128gcm-declarative-json', json_encode(['web_push' => 8030, 'notification' => ['title' => 'Alert', 'navigate' => 'https://example.com']], JSON_THROW_ON_ERROR), 0, ContentEncoding::aes128gcm],
    ['encrypt-aes128gcm-max-4078', str_repeat('x', Encryption::MAX_PAYLOAD_LENGTH), 0, ContentEncoding::aes128gcm],
    ['encrypt-aesgcm-unpadded', 'When I grow up, I want to be a watermelon', 0, ContentEncoding::aesgcm],
    ['encrypt-aesgcm-padded-64', 'Hello legacy WebPush', 64, ContentEncoding::aesgcm],
    ['encrypt-aesgcm-compat-2820', '{"title":"Legacy"}', Encryption::MAX_COMPATIBILITY_PAYLOAD_LENGTH, ContentEncoding::aesgcm],
];

foreach ($encInputs as [$id, $plaintext, $maxPad, $encoding]) {
    $padded = Encryption::padPayload($plaintext, $maxPad, $encoding);
    $salt = Base64Url::decode($rfc8291SaltB64);
    $result = Encryption::deterministicEncrypt(
        $padded,
        $rfc8291UaPublicB64,
        $rfc8291AuthB64,
        $encoding,
        [$asJwk],
        $salt
    );
    $header = Encryption::getContentCodingHeader($result['salt'], $result['localPublicKey'], $encoding);
    $body = $header . $result['cipherText'];

    $encryptionCases[] = [
        'id' => $id,
        'kind' => 'deterministic_encrypt',
        'input' => [
            'plaintext' => $plaintext,
            'max_length_to_pad' => $maxPad,
            'content_encoding' => $encoding->value,
            'user_public_key' => $rfc8291UaPublicB64,
            'user_auth_token' => $rfc8291AuthB64,
            'local_private_key' => $rfc8291AsPrivateB64,
            'local_public_key' => $rfc8291AsPublicB64,
            'salt' => $rfc8291SaltB64,
        ],
        'expected' => [
            'content_coding_header_b64' => Base64Url::encode($header),
            'content_coding_header_len' => Utils::safeStrlen($header),
            'ciphertext_b64' => Base64Url::encode($result['cipherText']),
            'ciphertext_len' => Utils::safeStrlen($result['cipherText']),
            'body_b64' => Base64Url::encode($body),
            'body_len' => Utils::safeStrlen($body),
        ],
    ];
}

// Public key serialization / unserialization cases
[$uaX, $uaY] = Utils::unserializePublicKey(Base64Url::decode($rfc8291UaPublicB64));
$encryptionCases[] = [
    'id' => 'pubkey-unserialize-valid',
    'kind' => 'public_key',
    'input' => ['public_key_b64' => $rfc8291UaPublicB64],
    'expected' => [
        'ok' => true,
        'x_hex' => bin2hex($uaX),
        'y_hex' => bin2hex($uaY),
    ],
];

$invalidPubErr = null;
try {
    Utils::unserializePublicKey(hex2bin('02' . str_repeat('11', 32)));
} catch (Throwable $e) {
    $invalidPubErr = $e->getMessage();
}
$encryptionCases[] = [
    'id' => 'pubkey-unserialize-compressed-rejected',
    'kind' => 'public_key',
    'input' => ['public_key_hex' => '02' . str_repeat('11', 32)],
    'expected' => [
        'ok' => false,
        'error_contains' => 'uncompressed',
        'php_error' => $invalidPubErr,
    ],
];

$writeJson($fixturesDir . '/encryption.json', ['cases' => $encryptionCases]);

// ---------------------------------------------------------------------------
// 2. VAPID fixtures (conformance/fixtures/vapid.json)
// ---------------------------------------------------------------------------

$vapidCases = [];

// VAPID::validate cases
$vapidValidateInputs = [
    [
        'vapid-validate-base64url',
        ['subject' => 'mailto:push@example.com', 'publicKey' => $vapidPublicB64, 'privateKey' => $vapidPrivateB64],
    ],
    [
        'vapid-validate-standard-base64',
        [
            'subject' => 'https://example.com',
            'publicKey' => base64_encode(Base64Url::decode($vapidPublicB64)),
            'privateKey' => base64_encode(Base64Url::decode($vapidPrivateB64)),
        ],
    ],
    [
        'vapid-validate-pem',
        ['subject' => 'mailto:push@example.com', 'pem' => $asPem],
    ],
    [
        'vapid-validate-missing-subject',
        ['publicKey' => $vapidPublicB64, 'privateKey' => $vapidPrivateB64],
    ],
    [
        'vapid-validate-missing-public-key',
        ['subject' => 'mailto:push@example.com', 'privateKey' => $vapidPrivateB64],
    ],
    [
        'vapid-validate-bad-public-key-len',
        ['subject' => 'mailto:push@example.com', 'publicKey' => Base64Url::encode(str_repeat("\x04", 64)), 'privateKey' => $vapidPrivateB64],
    ],
    [
        'vapid-validate-missing-private-key',
        ['subject' => 'mailto:push@example.com', 'publicKey' => $vapidPublicB64],
    ],
    [
        'vapid-validate-bad-private-key-len',
        ['subject' => 'mailto:push@example.com', 'publicKey' => $vapidPublicB64, 'privateKey' => Base64Url::encode(str_repeat("\x11", 31))],
    ],
    [
        'vapid-validate-invalid-pem',
        ['subject' => 'mailto:push@example.com', 'pem' => 'not-a-valid-pem'],
    ],
];

foreach ($vapidValidateInputs as [$id, $input]) {
    try {
        $validated = VAPID::validate($input);
        $vapidCases[] = [
            'id' => $id,
            'kind' => 'validate',
            'input' => $input,
            'expected' => [
                'ok' => true,
                'subject' => $validated['subject'],
                'public_key_b64' => Base64Url::encode($validated['publicKey']),
                'private_key_b64' => Base64Url::encode($validated['privateKey']),
                'public_key_len' => Utils::safeStrlen($validated['publicKey']),
                'private_key_len' => Utils::safeStrlen($validated['privateKey']),
            ],
        ];
    } catch (Throwable $e) {
        $vapidCases[] = [
            'id' => $id,
            'kind' => 'validate',
            'input' => $input,
            'expected' => [
                'ok' => false,
                'php_error' => $e->getMessage(),
            ],
        ];
    }
}

// VAPID::getVapidHeaders deterministic cases (split JWT into deterministic header + payload + signature length)
$vapidHeaderInputs = [
    ['vapid-headers-aes128gcm-mailto', 'https://push.example.net', 'mailto:push@example.com', ContentEncoding::aes128gcm, 1453523768],
    ['vapid-headers-aes128gcm-https', 'https://push.example.com', 'https://app.example.com', ContentEncoding::aes128gcm, 1475452165],
    ['vapid-headers-aesgcm-mailto', 'https://push.example.net', 'mailto:push@example.com', ContentEncoding::aesgcm, 1453523768],
];

$validatedVapid = VAPID::validate([
    'subject' => 'mailto:push@example.com',
    'publicKey' => $vapidPublicB64,
    'privateKey' => $vapidPrivateB64,
]);

foreach ($vapidHeaderInputs as [$id, $audience, $subject, $encoding, $exp]) {
    $headers = VAPID::getVapidHeaders(
        $audience,
        $subject,
        $validatedVapid['publicKey'],
        $validatedVapid['privateKey'],
        $encoding,
        $exp
    );

    $auth = $headers['Authorization'];
    if ($encoding === ContentEncoding::aes128gcm) {
        preg_match('/^vapid t=([^,]+), k=(.+)$/', $auth, $m);
        $jwt = $m[1];
        $kParam = $m[2];
        $scheme = 'vapid';
    } else {
        preg_match('/^WebPush (.+)$/', $auth, $m);
        $jwt = $m[1];
        $kParam = null;
        $scheme = 'WebPush';
    }
    [$hdrB64, $payB64, $sigB64] = explode('.', $jwt);

    $vapidCases[] = [
        'id' => $id,
        'kind' => 'headers',
        'input' => [
            'audience' => $audience,
            'subject' => $subject,
            'public_key' => $vapidPublicB64,
            'private_key' => $vapidPrivateB64,
            'content_encoding' => $encoding->value,
            'expiration' => $exp,
        ],
        'expected' => [
            'scheme' => $scheme,
            'jwt_header_b64' => $hdrB64,
            'jwt_payload_b64' => $payB64,
            'jwt_header' => json_decode(Base64Url::decode($hdrB64), true, 512, JSON_THROW_ON_ERROR),
            'jwt_payload' => json_decode(Base64Url::decode($payB64), true, 512, JSON_THROW_ON_ERROR),
            'signature_raw_len' => Utils::safeStrlen(Base64Url::decode($sigB64)),
            'k_param' => $kParam,
            'crypto_key' => $headers['Crypto-Key'] ?? null,
        ],
    ];
}

// Expiration defaulting & clamping (43200s = 12h)
foreach ([
    ['vapid-headers-default-expiration', null],
    ['vapid-headers-clamped-expiration', 9999999999],
] as [$id, $requestedExp]) {
    // Retry if wall clock ticks across second boundary
    do {
        $before = time();
        $headers = VAPID::getVapidHeaders(
            'https://push.example.com',
            'mailto:push@example.com',
            $validatedVapid['publicKey'],
            $validatedVapid['privateKey'],
            ContentEncoding::aes128gcm,
            $requestedExp
        );
        $after = time();
    } while ($before !== $after);

    preg_match('/^vapid t=([^,]+), k=/', $headers['Authorization'], $m);
    [, $payB64] = explode('.', $m[1]);
    $claims = json_decode(Base64Url::decode($payB64), true, 512, JSON_THROW_ON_ERROR);

    $vapidCases[] = [
        'id' => $id,
        'kind' => 'expiration_clamp',
        'input' => [
            'requested_expiration' => $requestedExp,
        ],
        'expected' => [
            'exp_delta_seconds' => $claims['exp'] - $before,
        ],
    ];
}

// VAPID::createVapidKeys structural invariants
$generated = VAPID::createVapidKeys();
$genPubRaw = Base64Url::decode($generated['publicKey']);
$genPrivRaw = Base64Url::decode($generated['privateKey']);
$vapidCases[] = [
    'id' => 'vapid-create-keys-invariants',
    'kind' => 'create_keys',
    'expected' => [
        'public_key_raw_len' => Utils::safeStrlen($genPubRaw),
        'public_key_prefix_hex' => bin2hex($genPubRaw[0]),
        'private_key_raw_len' => Utils::safeStrlen($genPrivRaw),
        'has_padding_chars' => str_contains($generated['publicKey'], '=') || str_contains($generated['privateKey'], '='),
    ],
];

$writeJson($fixturesDir . '/vapid.json', ['cases' => $vapidCases]);

// ---------------------------------------------------------------------------
// 3. Delivery & Subscription fixtures (conformance/fixtures/delivery.json)
// ---------------------------------------------------------------------------

$deliveryCases = [];

// Subscription::create cases
$subInputs = [
    [
        'subscription-create-nested-keys-default',
        [
            'endpoint' => 'https://push.example.com/sub/1',
            'keys' => ['p256dh' => $rfc8291UaPublicB64, 'auth' => $rfc8291AuthB64],
        ],
    ],
    [
        'subscription-create-nested-keys-aes128gcm',
        [
            'endpoint' => 'https://push.example.com/sub/2',
            'keys' => ['p256dh' => $rfc8291UaPublicB64, 'auth' => $rfc8291AuthB64],
            'contentEncoding' => 'aes128gcm',
        ],
    ],
    [
        'subscription-create-flat-keys',
        [
            'endpoint' => 'https://push.example.com/sub/3',
            'publicKey' => $rfc8291UaPublicB64,
            'authToken' => $rfc8291AuthB64,
            'contentEncoding' => 'aes128gcm',
        ],
    ],
    [
        'subscription-create-endpoint-only',
        ['endpoint' => 'https://push.example.com/sub/4'],
    ],
    [
        'subscription-create-empty-encoding-defaults-aesgcm',
        [
            'endpoint' => 'https://push.example.com/sub/5',
            'publicKey' => $rfc8291UaPublicB64,
            'authToken' => $rfc8291AuthB64,
            'contentEncoding' => '',
        ],
    ],
    [
        'subscription-create-unsupported-encoding',
        [
            'endpoint' => 'https://push.example.com/sub/6',
            'publicKey' => $rfc8291UaPublicB64,
            'authToken' => $rfc8291AuthB64,
            'contentEncoding' => 'rot13',
        ],
    ],
];

foreach ($subInputs as [$id, $input]) {
    try {
        $sub = Subscription::create($input);
        $deliveryCases[] = [
            'id' => $id,
            'kind' => 'subscription_create',
            'input' => $input,
            'expected' => [
                'ok' => true,
                'endpoint' => $sub->getEndpoint(),
                'public_key' => $sub->getPublicKey(),
                'auth_token' => $sub->getAuthToken(),
                'content_encoding' => $sub->getContentEncoding(),
            ],
        ];
    } catch (Throwable $e) {
        $deliveryCases[] = [
            'id' => $id,
            'kind' => 'subscription_create',
            'input' => $input,
            'expected' => [
                'ok' => false,
                'php_error' => $e->getMessage(),
            ],
        ];
    }
}

// WebPush default options & automatic padding
$httpFactory = new HttpFactory();
$defaultClient = new MockPushClient([]);
$defaultWp = new WebPush([], [], $defaultClient, $httpFactory, $httpFactory);
$deliveryCases[] = [
    'id' => 'webpush-default-options',
    'kind' => 'default_options',
    'expected' => [
        'default_options' => $defaultWp->getDefaultOptions(),
        'automatic_padding' => $defaultWp->getAutomaticPadding(),
        'is_automatic_padding' => $defaultWp->isAutomaticPadding(),
        'reuse_vapid_headers' => $defaultWp->getReuseVAPIDHeaders(),
    ],
];

$padToggleWp = new WebPush([], [], new MockPushClient([]), $httpFactory, $httpFactory);
$padToggleWp->setAutomaticPadding(false);
$padFalse = ['value' => $padToggleWp->getAutomaticPadding(), 'enabled' => $padToggleWp->isAutomaticPadding()];
$padToggleWp->setAutomaticPadding(true);
$padTrue = ['value' => $padToggleWp->getAutomaticPadding(), 'enabled' => $padToggleWp->isAutomaticPadding()];
$padToggleWp->setAutomaticPadding(512);
$padCustom = ['value' => $padToggleWp->getAutomaticPadding(), 'enabled' => $padToggleWp->isAutomaticPadding()];
$padNegErr = null;
try {
    $padToggleWp->setAutomaticPadding(-1);
} catch (Throwable $e) {
    $padNegErr = $e->getMessage();
}
$padBigErr = null;
try {
    $padToggleWp->setAutomaticPadding(Encryption::MAX_PAYLOAD_LENGTH + 1);
} catch (Throwable $e) {
    $padBigErr = $e->getMessage();
}
$deliveryCases[] = [
    'id' => 'webpush-automatic-padding-modes',
    'kind' => 'automatic_padding',
    'expected' => [
        'false' => $padFalse,
        'true' => $padTrue,
        'custom_512' => $padCustom,
        'negative_error' => $padNegErr,
        'too_large_error' => $padBigErr,
    ],
];

// Delivery HTTP request capture & report classification cases
$vapidAuth = [
    'VAPID' => [
        'subject' => 'mailto:push@example.com',
        'publicKey' => $vapidPublicB64,
        'privateKey' => $vapidPrivateB64,
    ],
];

$subAes128 = Subscription::create([
    'endpoint' => 'https://push.example.com/wpush/v2/sub-1',
    'publicKey' => $rfc8291UaPublicB64,
    'authToken' => $rfc8291AuthB64,
    'contentEncoding' => 'aes128gcm',
]);

$subAesGcm = Subscription::create([
    'endpoint' => 'https://push.example.com/wpush/v1/sub-2',
    'publicKey' => $rfc8291UaPublicB64,
    'authToken' => $rfc8291AuthB64,
    'contentEncoding' => 'aesgcm',
]);

// Case: aes128gcm with TTL, Urgency, Topic, VAPID, automaticPadding=false
$client1 = new MockPushClient([new Response(201, [], '')]);
$wp1 = (new WebPush($vapidAuth, [], $client1, $httpFactory, $httpFactory))->setAutomaticPadding(false);
$rep1 = $wp1->sendOneNotification($subAes128, 'hello webpush', ['TTL' => 3600, 'urgency' => 'high', 'topic' => 'news']);
$cap1 = $client1->captured[0];
$deliveryCases[] = [
    'id' => 'delivery-aes128gcm-with-options',
    'kind' => 'delivery_request',
    'input' => [
        'endpoint' => $subAes128->getEndpoint(),
        'content_encoding' => 'aes128gcm',
        'payload' => 'hello webpush',
        'automatic_padding' => 0,
        'options' => ['TTL' => 3600, 'urgency' => 'high', 'topic' => 'news'],
        'response_status' => 201,
    ],
    'expected' => [
        'method' => $cap1['method'],
        'uri' => $cap1['uri'],
        'content_type' => $cap1['headers']['Content-Type'] ?? null,
        'content_encoding' => $cap1['headers']['Content-Encoding'] ?? null,
        'content_length' => $cap1['headers']['Content-Length'] ?? null,
        'body_length' => $cap1['body_length'],
        'ttl' => $cap1['headers']['TTL'] ?? null,
        'urgency' => $cap1['headers']['Urgency'] ?? null,
        'topic' => $cap1['headers']['Topic'] ?? null,
        'has_authorization_vapid' => str_starts_with($cap1['headers']['Authorization'] ?? '', 'vapid t='),
        'has_crypto_key' => array_key_exists('Crypto-Key', $cap1['headers']),
        'has_encryption_header' => array_key_exists('Encryption', $cap1['headers']),
        'report' => [
            'success' => $rep1->isSuccess(),
            'expired' => $rep1->isSubscriptionExpired(),
            'status_code' => $rep1->getResponse()?->getStatusCode(),
            'reason' => $rep1->getReason(),
        ],
    ],
];

// Case: aesgcm with VAPID (combined Crypto-Key header)
$client2 = new MockPushClient([new Response(201, [], '')]);
$wp2 = (new WebPush($vapidAuth, [], $client2, $httpFactory, $httpFactory))->setAutomaticPadding(false);
$rep2 = $wp2->sendOneNotification($subAesGcm, 'hello legacy');
$cap2 = $client2->captured[0];
$deliveryCases[] = [
    'id' => 'delivery-aesgcm-with-vapid',
    'kind' => 'delivery_request',
    'input' => [
        'endpoint' => $subAesGcm->getEndpoint(),
        'content_encoding' => 'aesgcm',
        'payload' => 'hello legacy',
        'automatic_padding' => 0,
        'options' => [],
        'response_status' => 201,
    ],
    'expected' => [
        'method' => $cap2['method'],
        'uri' => $cap2['uri'],
        'content_type' => $cap2['headers']['Content-Type'] ?? null,
        'content_encoding' => $cap2['headers']['Content-Encoding'] ?? null,
        'content_length' => $cap2['headers']['Content-Length'] ?? null,
        'body_length' => $cap2['body_length'],
        'ttl' => $cap2['headers']['TTL'] ?? null,
        'has_authorization_webpush' => str_starts_with($cap2['headers']['Authorization'] ?? '', 'WebPush '),
        'has_encryption_salt_header' => str_starts_with($cap2['headers']['Encryption'] ?? '', 'salt='),
        'crypto_key_has_dh_and_p256ecdsa' => str_starts_with($cap2['headers']['Crypto-Key'] ?? '', 'dh=')
            && str_contains($cap2['headers']['Crypto-Key'] ?? '', ';p256ecdsa=' . $vapidPublicB64),
        'report' => [
            'success' => $rep2->isSuccess(),
            'expired' => $rep2->isSubscriptionExpired(),
            'status_code' => $rep2->getResponse()?->getStatusCode(),
            'reason' => $rep2->getReason(),
        ],
    ],
];

// Case: payloadless push
$client3 = new MockPushClient([new Response(201, [], '')]);
$wp3 = new WebPush($vapidAuth, [], $client3, $httpFactory, $httpFactory);
$rep3 = $wp3->sendOneNotification($subAes128, null);
$cap3 = $client3->captured[0];
$deliveryCases[] = [
    'id' => 'delivery-payloadless-push',
    'kind' => 'delivery_request',
    'input' => [
        'endpoint' => $subAes128->getEndpoint(),
        'content_encoding' => 'aes128gcm',
        'payload' => null,
        'response_status' => 201,
    ],
    'expected' => [
        'content_length' => $cap3['headers']['Content-Length'] ?? null,
        'body_length' => $cap3['body_length'],
        'has_content_type' => array_key_exists('Content-Type', $cap3['headers']),
        'has_content_encoding' => array_key_exists('Content-Encoding', $cap3['headers']),
        'ttl' => $cap3['headers']['TTL'] ?? null,
        'has_authorization_vapid' => str_starts_with($cap3['headers']['Authorization'] ?? '', 'vapid t='),
        'report' => [
            'success' => $rep3->isSuccess(),
            'expired' => $rep3->isSubscriptionExpired(),
        ],
    ],
];

// Case: declarative contentType application/json
$client4 = new MockPushClient([new Response(201, [], '')]);
$wp4 = (new WebPush($vapidAuth, [], $client4, $httpFactory, $httpFactory))->setAutomaticPadding(false);
$declMsg = (new DeclarativeWebPushMessage())->title('News')->navigate('https://example.com');
$wp4->sendOneNotification($subAes128, json_encode($declMsg->toArray(), JSON_THROW_ON_ERROR), $declMsg->getOptions());
$cap4 = $client4->captured[0];
$deliveryCases[] = [
    'id' => 'delivery-declarative-content-type',
    'kind' => 'delivery_request',
    'expected' => [
        'content_type' => $cap4['headers']['Content-Type'] ?? null,
        'content_encoding' => $cap4['headers']['Content-Encoding'] ?? null,
    ],
];

// Case: payload exceeding 4078 octets rejected at queueNotification
$tooBigErr = null;
try {
    $wp1->queueNotification($subAes128, str_repeat('a', Encryption::MAX_PAYLOAD_LENGTH + 1));
} catch (Throwable $e) {
    $tooBigErr = $e->getMessage();
}
$deliveryCases[] = [
    'id' => 'delivery-payload-too-large',
    'kind' => 'payload_limit',
    'input' => ['payload_length' => Encryption::MAX_PAYLOAD_LENGTH + 1],
    'expected' => [
        'rejected' => $tooBigErr !== null,
        'php_error' => $tooBigErr,
    ],
];

// Case: report status & expiry classification (200, 201, 404, 410, 429, 500, transport error)
$statusResponses = [
    ['status-200', new Response(200, [], 'ok')],
    ['status-201', new Response(201, [], '')],
    ['status-404-expired', new Response(404, [], 'Not Found')],
    ['status-410-expired', new Response(410, [], 'Gone')],
    ['status-429-rate-limited', new Response(429, [], 'Too Many Requests')],
    ['status-500-server-error', new Response(500, [], 'Internal Server Error')],
    ['status-transport-error', new MockTransportException('connection refused')],
];

foreach ($statusResponses as [$id, $respOrErr]) {
    $c = new MockPushClient([$respOrErr]);
    $wp = (new WebPush($vapidAuth, [], $c, $httpFactory, $httpFactory))->setAutomaticPadding(false);
    $r = $wp->sendOneNotification($subAes128, 'ping');
    $deliveryCases[] = [
        'id' => 'report-' . $id,
        'kind' => 'report_classification',
        'expected' => [
            'success' => $r->isSuccess(),
            'expired' => $r->isSubscriptionExpired(),
            'status_code' => $r->getResponse()?->getStatusCode(),
            'reason' => $r->getReason(),
            'endpoint' => $r->getEndpoint(),
        ],
    ];
}

// Case: queue count, batching, queue reset, and VAPID header reuse
$batchClient = new MockPushClient([
    new Response(201, [], ''),
    new Response(201, [], ''),
    new Response(201, [], ''),
]);
$batchWp = (new WebPush($vapidAuth, [], $batchClient, $httpFactory, $httpFactory))
    ->setAutomaticPadding(false)
    ->setReuseVAPIDHeaders(true);
$batchWp->queueNotification($subAes128, 'msg-1');
$batchWp->queueNotification($subAes128, 'msg-2');
$batchWp->queueNotification($subAes128, 'msg-3');
$pendingBefore = $batchWp->countPendingNotifications();
$batchReports = iterator_to_array($batchWp->flush(2), false);
$pendingAfter = $batchWp->countPendingNotifications();
$deliveryCases[] = [
    'id' => 'delivery-batch-queue-and-vapid-reuse',
    'kind' => 'batch_and_reuse',
    'expected' => [
        'pending_before_flush' => $pendingBefore,
        'pending_after_flush' => $pendingAfter,
        'report_count' => count($batchReports),
        'all_succeeded' => array_reduce($batchReports, static fn (bool $acc, MessageSentReport $r): bool => $acc && $r->isSuccess(), true),
        'reused_same_authorization_header' => $batchClient->captured[0]['headers']['Authorization'] === $batchClient->captured[1]['headers']['Authorization']
            && $batchClient->captured[1]['headers']['Authorization'] === $batchClient->captured[2]['headers']['Authorization'],
    ],
];

$writeJson($fixturesDir . '/delivery.json', ['cases' => $deliveryCases]);

// ---------------------------------------------------------------------------
// 4. Message builder fixtures (conformance/fixtures/messages.json)
// ---------------------------------------------------------------------------

$messageCases = [];

$msgEmpty = new WebPushMessage();
$messageCases[] = [
    'id' => 'message-webpush-empty',
    'kind' => 'webpush_message',
    'expected' => [
        'array' => $msgEmpty->toArray(),
        'options' => $msgEmpty->getOptions(),
    ],
];

$msgFull = (new WebPushMessage())
    ->title('New order')
    ->icon('/icons/order.png')
    ->badge('/icons/badge.png')
    ->image('/images/preview.jpg')
    ->body('Order #42 is ready')
    ->dir('ltr')
    ->lang('en')
    ->tag('order-42')
    ->renotify(true)
    ->requireInteraction(true)
    ->vibrate([100, 50, 100])
    ->action('View', 'view_order')
    ->action('Dismiss', 'dismiss_order', '/icons/close.png')
    ->data(['order_id' => 42])
    ->options(['TTL' => 300, 'urgency' => 'high', 'topic' => 'orders']);

$messageCases[] = [
    'id' => 'message-webpush-full',
    'kind' => 'webpush_message',
    'expected' => [
        'array' => $msgFull->toArray(),
        'options' => $msgFull->getOptions(),
    ],
];

$msgFalsy = (new WebPushMessage())
    ->title('Filter check')
    ->body('')
    ->renotify(false)
    ->requireInteraction(false)
    ->vibrate([])
    ->data(['count' => 0]);

$messageCases[] = [
    'id' => 'message-webpush-falsy-filtering',
    'kind' => 'webpush_message',
    'expected' => [
        'array' => $msgFalsy->toArray(),
        'options' => $msgFalsy->getOptions(),
    ],
];

$declMinimal = (new DeclarativeWebPushMessage())
    ->title('Minimal alert')
    ->navigate('https://example.com/alerts/1');

$messageCases[] = [
    'id' => 'message-declarative-minimal',
    'kind' => 'declarative_message',
    'expected' => [
        'array' => $declMinimal->toArray(),
        'options' => $declMinimal->getOptions(),
    ],
];

$declFull = (new DeclarativeWebPushMessage())
    ->title('System update')
    ->navigate('https://example.com/updates/9')
    ->body('Version 2 is live')
    ->badge('/badge.png')
    ->icon('/icon.png')
    ->image('/banner.png')
    ->dir('rtl')
    ->lang('ar')
    ->tag('sys-update')
    ->renotify(true)
    ->requireInteraction(true)
    ->silent(true)
    ->mutable(true)
    ->timestamp(1763059844)
    ->vibrate([200, 100])
    ->action('Open', 'open_update', 'https://example.com/updates/9')
    ->action('Later', 'snooze', 'https://example.com/snooze', '/snooze.png')
    ->data(['release' => '2.0'])
    ->options(['TTL' => 600, 'contentType' => 'application/json']);

$messageCases[] = [
    'id' => 'message-declarative-full',
    'kind' => 'declarative_message',
    'expected' => [
        'array' => $declFull->toArray(),
        'options' => $declFull->getOptions(),
    ],
];

$declMutableFalse = (new DeclarativeWebPushMessage())
    ->title('Immutable alert')
    ->navigate('https://example.com')
    ->mutable(false)
    ->silent(false)
    ->timestamp(0);

$messageCases[] = [
    'id' => 'message-declarative-mutable-false-and-falsy',
    'kind' => 'declarative_message',
    'expected' => [
        'array' => $declMutableFalse->toArray(),
        'options' => $declMutableFalse->getOptions(),
    ],
];

foreach ([
    ['message-declarative-missing-title', (new DeclarativeWebPushMessage())->navigate('https://example.com')],
    ['message-declarative-blank-title', (new DeclarativeWebPushMessage())->title("   \t ")->navigate('https://example.com')],
    ['message-declarative-missing-navigate', (new DeclarativeWebPushMessage())->title('Hello')],
    ['message-declarative-blank-navigate', (new DeclarativeWebPushMessage())->title('Hello')->navigate('   ')],
] as [$id, $invalidDecl]) {
    $errMsg = null;
    try {
        $invalidDecl->toArray();
    } catch (MessageValidationFailed $e) {
        $errMsg = $e->getMessage();
    }
    $messageCases[] = [
        'id' => $id,
        'kind' => 'declarative_validation_error',
        'expected' => [
            'failed' => $errMsg !== null,
            'php_error' => $errMsg,
        ],
    ];
}

$writeJson($fixturesDir . '/messages.json', ['cases' => $messageCases]);

// ---------------------------------------------------------------------------
// 5. Channel, Config, and Subscription storage fixtures (channel.json)
// ---------------------------------------------------------------------------

$channelCases = [];

// Config defaults directly from vendor/laravel-notification-channels/webpush/config/webpush.php
$defaultConfig = require __DIR__ . '/vendor/laravel-notification-channels/webpush/config/webpush.php';
$channelCases[] = [
    'id' => 'config-webpush-defaults',
    'kind' => 'config_defaults',
    'expected' => [
        'vapid' => $defaultConfig['vapid'],
        'table_name' => $defaultConfig['table_name'],
        'database_connection' => $defaultConfig['database_connection'],
        'client_options' => $defaultConfig['client_options'],
        'automatic_padding' => $defaultConfig['automatic_padding'],
        'endpoint_max_length' => PushSubscription::ENDPOINT_MAX_LENGTH,
    ],
];

// Set up minimal Illuminate container + SQLite in-memory DB + Events dispatcher
$container = new Container();
Container::setInstance($container);
Facade::setFacadeApplication($container);

$configRepo = new ConfigRepository([
    'webpush' => [
        'vapid' => [
            'subject' => 'mailto:push@example.com',
            'public_key' => $vapidPublicB64,
            'private_key' => $vapidPrivateB64,
            'pem_file' => null,
        ],
        'model' => PushSubscription::class,
        'table_name' => 'push_subscriptions',
        'database_connection' => 'default',
        'client_options' => [],
        'automatic_padding' => false,
    ],
]);
$container->instance('config', $configRepo);

$capsule = new Capsule($container);
$capsule->addConnection([
    'driver' => 'sqlite',
    'database' => ':memory:',
    'prefix' => '',
], 'default');
$capsule->setAsGlobal();
$capsule->bootEloquent();

$schema = $capsule->schema('default');
$schema->create('users', static function (Blueprint $table): void {
    $table->increments('id');
    $table->string('email');
});
$schema->create('push_subscriptions', static function (Blueprint $table): void {
    $table->bigIncrements('id');
    $table->morphs('subscribable', 'push_subscriptions_subscribable_morph_idx');
    $table->string('endpoint', PushSubscription::ENDPOINT_MAX_LENGTH)->unique();
    $table->string('public_key')->nullable();
    $table->string('auth_token')->nullable();
    $table->string('content_encoding')->nullable();
    $table->timestamps();
});

final class TestUser extends Model
{
    use HasPushSubscriptions;
    use Notifiable;

    protected $table = 'users';
    public $timestamps = false;
    protected $fillable = ['email'];
}

final class TestPushNotification extends LaravelNotification
{
    public function __construct(private WebPushMessageInterface $message) {}

    public function toWebPush(mixed $notifiable, mixed $notification): WebPushMessageInterface
    {
        return $this->message;
    }
}

$userA = TestUser::query()->create(['email' => 'user-a@example.com']);
$userB = TestUser::query()->create(['email' => 'user-b@example.com']);

// Storage lifecycle cases
$subA1 = $userA->updatePushSubscription('https://push.example.com/sub/a1', $rfc8291UaPublicB64, $rfc8291AuthB64, 'aes128gcm');
$ownsA = $userA->ownsPushSubscription($subA1);
$ownsB = $userB->ownsPushSubscription($subA1);

// Update same endpoint for same owner
$subA1Updated = $userA->updatePushSubscription('https://push.example.com/sub/a1', $rfc8291UaPublicB64, $rfc8291AuthB64, 'aesgcm');
$countAfterUpdate = $userA->pushSubscriptions()->count();

// Transfer endpoint ownership from userA to userB
$subB1 = $userB->updatePushSubscription('https://push.example.com/sub/a1', $rfc8291UaPublicB64, $rfc8291AuthB64, 'aes128gcm');
$userACountAfterTransfer = $userA->pushSubscriptions()->count();
$userBCountAfterTransfer = $userB->pushSubscriptions()->count();
$foundByEndpoint = PushSubscription::findByEndpoint('https://push.example.com/sub/a1');

// Delete by endpoint
$userB->deletePushSubscription('https://push.example.com/sub/a1');
$userBCountAfterDelete = $userB->pushSubscriptions()->count();

$channelCases[] = [
    'id' => 'storage-subscription-lifecycle',
    'kind' => 'subscription_storage',
    'expected' => [
        'created_encoding' => $subA1->content_encoding?->value,
        'owns_true' => $ownsA,
        'owns_false' => $ownsB,
        'updated_same_id' => $subA1->id === $subA1Updated->id,
        'updated_encoding' => $subA1Updated->content_encoding?->value,
        'count_after_update' => $countAfterUpdate,
        'user_a_count_after_transfer' => $userACountAfterTransfer,
        'user_b_count_after_transfer' => $userBCountAfterTransfer,
        'transferred_owner_id' => (int) $foundByEndpoint?->subscribable_id,
        'user_b_id' => (int) $userB->id,
        'user_b_count_after_delete' => $userBCountAfterDelete,
    ],
];

// Channel send with empty subscriptions
$events = new Dispatcher($container);
$dispatched = [];
$events->listen(NotificationSent::class, static function (NotificationSent $e) use (&$dispatched): void {
    $dispatched[] = ['event' => 'NotificationSent', 'endpoint' => $e->subscription->endpoint, 'status' => $e->report->getResponse()?->getStatusCode()];
});
$events->listen(NotificationFailed::class, static function (NotificationFailed $e) use (&$dispatched): void {
    $dispatched[] = ['event' => 'NotificationFailed', 'endpoint' => $e->subscription->endpoint, 'status' => $e->report->getResponse()?->getStatusCode(), 'expired' => $e->report->isSubscriptionExpired()];
});

$reportHandler = new ReportHandler($events);

$emptyClient = new MockPushClient([]);
$emptyChannel = new WebPushChannel((new WebPush($vapidAuth, [], $emptyClient, $httpFactory, $httpFactory))->setAutomaticPadding(false), $reportHandler);
$emptyReports = $emptyChannel->send($userA, new TestPushNotification((new WebPushMessage())->title('Empty')));
$channelCases[] = [
    'id' => 'channel-send-no-subscriptions',
    'kind' => 'channel_send',
    'expected' => [
        'report_count' => count($emptyReports),
        'http_requests' => count($emptyClient->captured),
        'events' => $dispatched,
    ],
];

// Channel send with mixed outcomes: 201 (keep + Sent), 404 (delete + Failed), 410 (delete + Failed), 500 (keep + Failed)
$dispatched = [];
$userA->updatePushSubscription('https://push.example.com/sub/ok', $rfc8291UaPublicB64, $rfc8291AuthB64, null); // null encoding -> defaults to aes128gcm
$userA->updatePushSubscription('https://push.example.com/sub/not-found', $rfc8291UaPublicB64, $rfc8291AuthB64, 'aes128gcm');
$userA->updatePushSubscription('https://push.example.com/sub/gone', $rfc8291UaPublicB64, $rfc8291AuthB64, 'aes128gcm');
$userA->updatePushSubscription('https://push.example.com/sub/server-err', $rfc8291UaPublicB64, $rfc8291AuthB64, 'aes128gcm');
$userA->refresh();

$mixedClient = new MockPushClient([
    new Response(201, [], ''),
    new Response(404, [], 'Not Found'),
    new Response(410, [], 'Gone'),
    new Response(500, [], 'Internal Server Error'),
]);
$mixedChannel = new WebPushChannel((new WebPush($vapidAuth, [], $mixedClient, $httpFactory, $httpFactory))->setAutomaticPadding(false), $reportHandler);
$mixedReports = $mixedChannel->send($userA, new TestPushNotification((new WebPushMessage())->title('Batch')->body('Hello')));

$remainingEndpoints = $userA->pushSubscriptions()->orderBy('endpoint')->pluck('endpoint')->all();

$channelCases[] = [
    'id' => 'channel-send-mixed-outcomes-and-expiry',
    'kind' => 'channel_send',
    'expected' => [
        'report_count' => count($mixedReports),
        'null_encoding_defaulted_to' => $mixedClient->captured[0]['headers']['Content-Encoding'] ?? null,
        'events' => $dispatched,
        'remaining_endpoints' => $remainingEndpoints,
    ],
];

// Channel send with DeclarativeWebPushMessage
$dispatched = [];
$userB->updatePushSubscription('https://push.example.com/sub/decl', $rfc8291UaPublicB64, $rfc8291AuthB64, 'aes128gcm');
$userB->refresh();
$declClient = new MockPushClient([new Response(201, [], '')]);
$declChannel = new WebPushChannel((new WebPush($vapidAuth, [], $declClient, $httpFactory, $httpFactory))->setAutomaticPadding(false), $reportHandler);
$declReports = $declChannel->send($userB, new TestPushNotification((new DeclarativeWebPushMessage())->title('Decl')->navigate('https://example.com')));

$channelCases[] = [
    'id' => 'channel-send-declarative',
    'kind' => 'channel_send',
    'expected' => [
        'report_count' => count($declReports),
        'content_type' => $declClient->captured[0]['headers']['Content-Type'] ?? null,
        'content_encoding' => $declClient->captured[0]['headers']['Content-Encoding'] ?? null,
        'events' => $dispatched,
    ],
];

$writeJson($fixturesDir . '/channel.json', ['cases' => $channelCases]);

// ---------------------------------------------------------------------------
// Manifest with provenance
// ---------------------------------------------------------------------------

$packages = [];
foreach ([
    'laravel-notification-channels/webpush',
    'minishlink/web-push',
    'guzzlehttp/guzzle',
    'guzzlehttp/psr7',
    'illuminate/config',
    'illuminate/console',
    'illuminate/container',
    'illuminate/database',
    'illuminate/events',
    'illuminate/notifications',
    'illuminate/support',
    'web-token/jwt-library',
] as $pkg) {
    if (InstalledVersions::isInstalled($pkg)) {
        $packages[$pkg] = InstalledVersions::getPrettyVersion($pkg);
    }
}
ksort($packages);

$fileCounts = [
    'encryption.json' => count($encryptionCases),
    'vapid.json' => count($vapidCases),
    'delivery.json' => count($deliveryCases),
    'messages.json' => count($messageCases),
    'channel.json' => count($channelCases),
];

$manifest = [
    'format_version' => 1,
    'generator' => 'conformance/php/generate.php',
    'php' => PHP_VERSION,
    'extensions' => [
        'curl' => phpversion('curl') ?: 'bundled',
        'mbstring' => phpversion('mbstring') ?: 'bundled',
        'openssl' => phpversion('openssl') ?: 'bundled',
        'pdo_sqlite' => phpversion('pdo_sqlite') ?: 'bundled',
    ],
    'packages' => $packages,
    'files' => $fileCounts,
    'total_cases' => array_sum($fileCounts),
];

$writeJson($fixturesDir . '/manifest.json', $manifest);

echo "Generated {$manifest['total_cases']} conformance cases across " . count($fileCounts) . " files.\n";

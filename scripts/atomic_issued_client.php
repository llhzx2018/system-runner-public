<?php
declare(strict_types=1);

// Isolated test process. Change only the single channel GET's ref, never
// the client state, response bytes, product route or authorization.
namespace CoreUpdates {
    function curl_init($url = null) {
        if ($url === $GLOBALS['channelUrl']) {
            if (++$GLOBALS['reads'] !== 1) {
                throw new \RuntimeException('CHANNEL_READ_COUNT');
            }
            $url = substr($url, 0, -4).$GLOBALS['head'];
        }
        return \curl_init($url);
    }
}

namespace {
    function requireClient(bool $ok): void {
        if (!$ok) {
            throw new RuntimeException('CLIENT_ASSERTION');
        }
    }
    function refused(callable $operation, string $marker): void {
        try {
            $operation();
        } catch (RuntimeException $e) {
            requireClient($e->getMessage() === $marker);
            return;
        }
        throw new RuntimeException('MISSING_DENIAL');
    }
    function ordered(mixed $x): mixed {
        if (!is_array($x)) return $x;
        ksort($x);
        return array_map('ordered', $x);
    }

    try {
        if (PHP_SAPI !== 'cli' || $argc !== 9) exit(2);
        [, $dir, $file, $out, $channel, $cid, $repo, $rid, $path] = $argv;
        $data = json_decode(file_get_contents($file), true, 64, JSON_THROW_ON_ERROR);
        $cid = (int)$cid;
        $rid = (int)$rid;
        $head = $data['facts']['channel_source'];
        $old = $data['baseline']['target_version'];
        $schema = $data['baseline']['schema_to'];
        $channelUrl = "https://api.github.com/repositories/$cid/contents/$path?ref=main";
        $reads = 0;
        $token = getenv('VF_PRIVATE_READ_TOKEN');
        requireClient(is_string($token) && $token !== '' && !file_exists($out)
            && preg_match('/^[a-f0-9]{40}$/D', $head) === 1);
        $compat = $data['request']['review']['project'] === 'APP01';
        require $dir.'/UpdateAdapter.php';
        require $dir.'/UpdateCore.php';
        require $dir.($compat ? '/PermanentGitHubClient.php' : '/GitHubClient.php');
        $type = $compat ? CoreUpdates\PermanentGitHubClient::class : CoreUpdates\GitHubClient::class;
        $new = static fn() => $type::forPermanent($token, $cid, $rid);
        $client = $new();
        $offer = $client->fetchChannelManifest($channel, $path, 'main');
        requireClient($reads === 1 && ordered($offer) === ordered($data['offer']));
        // APP07 uses its issued PermanentUpdateSource policy (separate tokenless
        // phase). Its P01_STARTNEW protocol cannot be passed to UpdateCore::check.
        if ($data['request']['review']['project'] !== 'APP07') {
            $core = new CoreUpdates\UpdateCore($data['baseline']['project_id'], 'APP', $rid, $cid);
            $check = static fn($v, $s, $m) => $core->check($v, $s, $m)['status'];
            requireClient($check($old, $schema, $offer) === 'AVAILABLE');
            requireClient($check($offer['target_version'], $schema, $offer) === 'UP_TO_DATE');
            requireClient($check($old, $schema.'-different', $offer) === 'BLOCKED_SCHEMA');
            $bad = $offer;
            unset($bad['identity_mode']);
            requireClient($check($old, $schema, $bad) === 'BLOCKED_IDENTITY');
            $bad = $offer;
            $bad['repository_id'] = 1;
            requireClient($check($old, $schema, $bad) === 'BLOCKED_IDENTITY');
        } else {
            requireClient($offer['project_id'] === 'P01_STARTNEW' && $offer['supported_from'] === [$old]
                && $offer['schema_from'] === $schema && $offer['version'] === $offer['target_version']);
        }
        $bad = $offer;
        $bad['release_id'] = $offer['release_id'] === 1 ? 2 : 1;
        refused(fn() => $client->downloadManifestAsset($bad, $rid, $repo, $out),
                'VERIFIED_CHANNEL_MANIFEST_REQUIRED');
        refused(fn() => $new()->downloadManifestAsset($offer, $rid, $repo, $out),
                'VERIFIED_CHANNEL_MANIFEST_REQUIRED');
        $asset = $client->downloadManifestAsset($offer, $rid, $repo, $out);
        requireClient($asset['id'] === $offer['asset_id'] && $asset['state'] === 'uploaded');
        $client->assertVerifiedDownload($offer, $out, $cid, $rid);
        if (isset($core)) requireClient($core->verifyPackage($out, $offer)['status'] === 'VERIFIED');
        refused(fn() => $new()->assertVerifiedDownload($offer, $out, $cid, $rid),
                'VERIFIED_RELEASE_DOWNLOAD_REQUIRED');
        echo "ATOMIC_ISSUED_TRANSPORT=PASS\n";
    } catch (Throwable $e) {
        exit(1);
    }
}

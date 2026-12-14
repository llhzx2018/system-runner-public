<?php
declare(strict_types=1);

/*
 * Real installed-client proof for the reviewed v516 bootstrap lane.
 * Load the client and UpdateCore from the isolated v516 installation, never
 * from the candidate checkout. The candidate contributes only the pinned
 * staged Manifest fixture; the active SYS02 main Manifest remains read-only.
 */

ini_set('display_errors', '0');
ini_set('log_errors', '0');
error_reporting(E_ALL);

function p01v516_stop(string $code): never
{
    throw new RuntimeException($code);
}

function p01v516_same(array $actual, array $expected): bool
{
    foreach ($expected as $key => $value) {
        if (!array_key_exists($key, $actual) || $actual[$key] !== $value) {
            return false;
        }
    }
    return true;
}

$destination = '';
$tampered = '';
$verifiedForApply = false;
try {
    if (PHP_SAPI !== 'cli' || $argc !== 4) {
        p01v516_stop('CLI_ARGUMENTS_REQUIRED');
    }
    $site = realpath($argv[1]);
    $candidate = realpath($argv[2]);
    $profilePath = realpath($argv[3]);
    $stage = getenv('VF_TEST_STAGE');
    $token = getenv('VF_PRIVATE_READ_TOKEN');
    if (!is_string($site) || !is_dir($site) || is_link($argv[1])
        || !is_string($candidate) || !is_dir($candidate) || is_link($argv[2])
        || !is_string($profilePath) || !is_file($profilePath) || is_link($argv[3])
        || !is_string($stage) || $stage === '' || is_link($stage)
        || !is_string($token) || trim($token) === '') {
        p01v516_stop('INPUT_SCOPE_INVALID');
    }
    $stageRoot = realpath($stage);
    if (!is_string($stageRoot) || !is_dir($stageRoot) || is_link($stage)) {
        p01v516_stop('STAGE_ROOT_INVALID');
    }
    $profileRaw = file_get_contents($profilePath);
    $profile = is_string($profileRaw) ? json_decode($profileRaw, true, 512, JSON_THROW_ON_ERROR) : null;
    if (!is_array($profile)
        || ($profile['source_version'] ?? null) !== '2.47.516'
        || !is_string($profile['target_sha'] ?? null) || !preg_match('/^[0-9a-f]{40}$/D', $profile['target_sha'])
        || !is_string($profile['target_tree'] ?? null) || !preg_match('/^[0-9a-f]{40}$/D', $profile['target_tree'])
        || !is_string($profile['bootstrap_script_blob'] ?? null) || !preg_match('/^[0-9a-f]{40}$/D', $profile['bootstrap_script_blob'])) {
        p01v516_stop('PROFILE_IDENTITY_INVALID');
    }

    // Recheck the approved exact checkout locally before loading any client.
    // Git receives no runtime read credential. The trusted Python wrapper
    // separately binds this profile to the live Owner request and PR review.
    $gitEnvironment = ['PATH' => (string)getenv('PATH'), 'HOME' => (string)getenv('HOME'),
        'LANG' => 'C', 'GIT_CONFIG_NOSYSTEM' => '1', 'GIT_CONFIG_GLOBAL' => '/dev/null'];
    $checks = [
        ['HEAD', $profile['target_sha']],
        ['HEAD^{tree}', $profile['target_tree']],
        ['HEAD:scripts/p01_v516_repository_id_bootstrap.php', $profile['bootstrap_script_blob']],
    ];
    foreach ($checks as [$revision, $expected]) {
        $proc = proc_open(['git', '-C', $candidate, 'rev-parse', $revision],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $gitEnvironment);
        if (!is_resource($proc)) p01v516_stop('PROFILE_GIT_PROBE_FAILED');
        fclose($pipes[0]);
        $out = stream_get_contents($pipes[1], 256);
        $err = stream_get_contents($pipes[2], 256);
        fclose($pipes[1]);
        fclose($pipes[2]);
        if (proc_close($proc) !== 0 || !is_string($out) || trim($out) !== $expected || $err !== '') {
            p01v516_stop('PROFILE_GIT_IDENTITY_MISMATCH');
        }
    }
    $bootstrapPath = $candidate . '/scripts/p01_v516_repository_id_bootstrap.php';
    $bootstrapBytes = is_file($bootstrapPath) && !is_link($bootstrapPath) ? file_get_contents($bootstrapPath) : false;
    if (!is_string($bootstrapBytes) ||
        sha1('blob ' . strlen($bootstrapBytes) . "\0" . $bootstrapBytes) !== $profile['bootstrap_script_blob']) {
        p01v516_stop('PROFILE_BOOTSTRAP_BLOB_MISMATCH');
    }

    // No full application bootstrap or other product code gets the read token.
    if (trim((string)file_get_contents($site . '/VERSION.txt')) !== '2.47.516') {
        p01v516_stop('INSTALLED_VERSION_MISMATCH');
    }
    require_once $site . '/app/CoreUpdates/GitHubClient.php';
    require_once $site . '/app/CoreUpdates/UpdateCore.php';
    if (!class_exists('CoreUpdates\\GitHubClient')
        || !class_exists('CoreUpdates\\UpdateCore')
        || !class_exists('CoreUpdates\\RepositoryIdentity')) {
        p01v516_stop('INSTALLED_LEGACY_CLIENT_NOT_LOADED');
    }

    $client = new \CoreUpdates\GitHubClient($token);
    $core = new \CoreUpdates\UpdateCore('P01', 'APP');

    // The active channel must remain the original 515 -> 516 transition.
    $liveManifest = $client->fetchProjectManifest(
        'llhzx2018/core-updates', 'P01.json', 'main'
    );
    $core->validateManifest($liveManifest);
    if (!p01v516_same($liveManifest, $profile['active_manifest'])
        || \CoreUpdates\RepositoryIdentity::isPermanentOffer($liveManifest)) {
        p01v516_stop('LIVE_MAIN_MANIFEST_NOT_EXPECTED_515_TO_516');
    }
    echo "P01_V516_LIVE_MAIN_MANIFEST=PASS\n";

    // PR #1001's 516 -> 518 Manifest is a local, byte-pinned test fixture,
    // never fetched from a non-main ref or activated as the live channel.
    $fixturePath = $candidate . '/' . $profile['manifest_fixture_path'];
    if (is_link($fixturePath) || !is_file($fixturePath)) {
        p01v516_stop('STAGE2_FIXTURE_MISSING');
    }
    $fixture = file_get_contents($fixturePath);
    if (!is_string($fixture)
        || sha1('blob ' . strlen($fixture) . "\0" . $fixture) !== $profile['manifest_fixture_blob']) {
        p01v516_stop('STAGE2_FIXTURE_BLOB_MISMATCH');
    }
    $manifest = json_decode($fixture, true, 512, JSON_THROW_ON_ERROR);
    if (!is_array($manifest)) {
        p01v516_stop('STAGE2_FIXTURE_JSON_INVALID');
    }
    $core->validateManifest($manifest);
    $expectedManifest = $profile['v518'];
    unset($expectedManifest['asset_id']);
    if (!p01v516_same($manifest, $expectedManifest)
        || \CoreUpdates\RepositoryIdentity::isPermanentOffer($manifest)) {
        p01v516_stop('STAGE2_MANIFEST_POLICY_MISMATCH');
    }
    echo "P01_V516_STAGE2_MANIFEST=PASS\n";

    $offer = $core->check('2.47.516', '2026102201', $manifest);
    if (($offer['status'] ?? null) !== 'AVAILABLE') {
        p01v516_stop('UPDATECORE_REJECTED_516_TO_518');
    }
    echo "P01_V516_UPDATECORE_OFFER=PASS\n";

    $assetProfile = $profile['v518'];
    $destination = $stageRoot . '/p01-v518-legacy-compatibility.zip';
    if (file_exists($destination) || is_link($destination)) {
        p01v516_stop('DESTINATION_ALREADY_EXISTS');
    }
    // Use the installed, bootstrapped v516 client and the legacy repository
    // slug; RepositoryIdentity must resolve it to the pinned APP01 Repository ID.
    $asset = $client->downloadReleaseAsset(
        'llhzx2018/vf-start',
        $assetProfile['release_tag'],
        $assetProfile['asset_name'],
        $destination
    );
    if (($asset['id'] ?? null) !== $assetProfile['asset_id']
        || ($asset['name'] ?? null) !== $assetProfile['asset_name']
        || ($asset['state'] ?? null) !== 'uploaded'
        || ($asset['size'] ?? null) !== $assetProfile['asset_bytes']
        || (isset($asset['digest']) && $asset['digest'] !== 'sha256:' . $assetProfile['asset_sha256'])) {
        p01v516_stop('OFFICIAL_V518_ASSET_IDENTITY_MISMATCH');
    }
    echo "P01_V516_V518_ASSET_IDENTITY=PASS\n";

    $verified = $core->verifyPackage($destination, $manifest);
    $bytes = filesize($destination);
    $sha256 = hash_file('sha256', $destination);
    if (($verified['status'] ?? null) !== 'VERIFIED'
        || $bytes !== $assetProfile['asset_bytes']
        || !is_string($sha256) || !hash_equals($assetProfile['asset_sha256'], $sha256)) {
        p01v516_stop('OFFICIAL_V518_ASSET_INTEGRITY_MISMATCH');
    }
    echo "P01_V516_V518_ASSET_INTEGRITY=PASS\n";
    // Corrupt a separate synthetic copy, never the official bytes.
    $tampered = $stageRoot . '/p01-v518-tampered.zip';
    if (file_exists($tampered) || is_link($tampered)) {
        p01v516_stop('TAMPER_FIXTURE_EXISTS');
    }
    $raw = file_get_contents($destination);
    if (!is_string($raw) || strlen($raw) !== $assetProfile['asset_bytes']) {
        p01v516_stop('TAMPER_FIXTURE_INPUT');
    }
    $raw[0] = chr(ord($raw[0]) ^ 1);
    if (file_put_contents($tampered, $raw, LOCK_EX) !== strlen($raw)
        || !chmod($tampered, 0600)) {
        p01v516_stop('TAMPER_FIXTURE_WRITE');
    }
    $rejected = $core->verifyPackage($tampered, $manifest);
    if (($rejected['status'] ?? null) !== 'ASSET_HASH_MISMATCH') {
        p01v516_stop('TAMPERED_ASSET_NOT_REJECTED');
    }
    if (!unlink($tampered)) {
        p01v516_stop('TAMPER_FIXTURE_CLEANUP');
    }
    $tampered = '';
    echo "P01_V516_TAMPERED_ASSET_REJECTED=PASS\n";
    // Keep the verified original only in the current private temporary
    // workspace for the next credential-free Atomic apply step.
    $verifiedForApply = true;
} catch (Throwable $error) {
    $message = $error->getMessage();
    $safe = preg_match('/^[A-Z0-9_:-]{3,100}$/D', $message) === 1
        ? $message
        : (preg_match('/\\bHTTP[ =:]*(401|403|404|429|5[0-9]{2})\\b/i', $message, $match)
            ? 'HTTP_' . $match[1] : 'P01_V516_REMOTE_UNCLASSIFIED');
    fwrite(STDERR, "P01_V516_REMOTE_STOP=" . $safe . "\n");
    $exitCode = 1;
} finally {
    if ($tampered !== '' && is_file($tampered) && !is_link($tampered)) {
        if (!unlink($tampered)) $exitCode = 1;
    }
    if (!$verifiedForApply && $destination !== '' && is_file($destination) && !is_link($destination)) {
        if (!unlink($destination)) $exitCode = 1;
    }
}
if (($exitCode ?? 0) !== 0) {
    exit(1);
}

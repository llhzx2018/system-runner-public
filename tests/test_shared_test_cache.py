import os
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from shared_test_cache import materialize, blob_id

class CacheTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cache = self.root / "cache"
        self.cache.mkdir(mode=0o700)
        self.data = {"shared_test_execution.py": b"engine", "shared_test_result.py": b"result"}
        self.blobs = {k: blob_id(v) for k,v in self.data.items()}
        self.calls = []
    def fetch(self, commit, name, expected):
        self.calls.append(name)
        return self.data[name]
    def run_cache(self, name, commit="a"*40, fetch=None):
        dest = self.root / name
        dest.mkdir(mode=0o700)
        return materialize(self.cache, dest, commit=commit, blobs=self.blobs, fetch=fetch or self.fetch)
    def test_cold_and_offline_warm_hit(self):
        self.assertEqual(self.run_cache("a")["misses"],2)
        self.assertEqual(self.run_cache("b",fetch=lambda *args: self.fail("network on cache hit"))["hits"],2)
        self.assertEqual((self.root/"b"/"shared_test_execution.py").read_bytes(),b"engine")
    def test_new_version_is_independent(self):
        self.run_cache("a")
        self.assertEqual(self.run_cache("b",commit="b"*40)["misses"],2)
    def test_tampered_cache_fails_closed(self):
        self.run_cache("a")
        (self.cache/"public-engine-cache"/("a"*40)/"shared_test_execution.py").write_bytes(b"bad")
        with self.assertRaisesRegex(ValueError,"CACHE_IDENTITY_MISMATCH"):
            self.run_cache("b")
    def test_symlink_denied(self):
        self.run_cache("a")
        p=self.cache/"public-engine-cache"/("a"*40)/"shared_test_execution.py"
        p.unlink()
        p.symlink_to(self.root/"a"/"shared_test_execution.py")
        with self.assertRaises(OSError):
            self.run_cache("b")
    def test_bad_download_not_published(self):
        with self.assertRaisesRegex(ValueError,"DOWNLOAD_IDENTITY_MISMATCH"):
            self.run_cache("a",fetch=lambda *args: b"bad")
        self.assertEqual(self.run_cache("b")["misses"],2)
    def test_unsafe_parent_denied(self):
        os.chmod(self.cache,0o755)
        with self.assertRaisesRegex(ValueError,"CACHE_DIRECTORY_UNSAFE"):
            self.run_cache("a")


class HoldCacheTests(unittest.TestCase):
    def test_reviewed_fixed_pins_are_complete(self):
        import shared_test_cache as c
        self.assertTrue(c.HEX.fullmatch(c.HOLD_COMMIT))
        self.assertEqual(len(c.HOLD_FILES),7)
        self.assertTrue(all(c.HEX.fullmatch(pin) for _,pin in c.HOLD_FILES.values()))
        self.assertEqual(c.HOLD_FILES["pages_contract.py"][1],"f8d6cd679b809a439ead6eae3ed3e758ae3d1ec2")

    def test_fixed_hold_bundle_cold_warm_and_corruption(self):
        from unittest.mock import patch
        import shared_test_cache as c
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); parent=root/'queue'; parent.mkdir(mode=0o700)
            data={n: ('public-fixture:'+n).encode() for n in c.HOLD_FILES}
            pins={n:(row[0],c.blob_id(data[n])) for n,row in c.HOLD_FILES.items()}
            calls=[]
            def fetch(commit,name,pin):
                self.assertEqual(commit,c.HOLD_COMMIT); calls.append(name); return data[name]
            with patch.object(c,'HOLD_FILES',pins):
                for n in ('cold','warm','bad'):
                    (root/n).mkdir(mode=0o700)
                self.assertEqual(c.materialize_hold(parent,root/'cold',fetch)['misses'],7)
                self.assertEqual(c.materialize_hold(parent,root/'warm',lambda *a:self.fail('network on hit'))['hits'],7)
                self.assertEqual(len(calls),7)
                for n in data:self.assertEqual((root/'warm'/n).read_bytes(),data[n])
                (parent/'public-engine-cache'/c.HOLD_COMMIT/next(iter(data))).write_bytes(b'tampered')
                with self.assertRaisesRegex(ValueError,'CACHE_IDENTITY_MISMATCH'):
                    c.materialize_hold(parent,root/'bad',lambda *a:self.fail('retry on corruption'))

    def test_fixed_profile_rejects_wrong_source_before_network(self):
        import shared_test_cache as c
        for commit,name,pin in ((c.HOLD_COMMIT,'../private.php','a'*40),('b'*40,'targets.json',c.HOLD_FILES['targets.json'][1]),(c.HOLD_COMMIT,'targets.json','c'*40)):
            with self.assertRaisesRegex(ValueError,'CACHE_PIN_INVALID'):
                c.fetch_hold_public(commit,name,pin)


class PublicTransportTests(unittest.TestCase):
    def setUp(self):
        from unittest.mock import patch
        import shared_test_cache as c
        self.c = c
        self.data = b"public-engine-fixture"
        self.pin = c.blob_id(self.data)
        self.args = ("a"*40, "shared_test_execution.py", self.pin)
        self.open = self.enterContext(patch.object(c.urllib.request, "urlopen"))
        self.sleep = self.enterContext(patch.object(c.time, "sleep"))

    def response(self, data):
        from unittest.mock import MagicMock
        r = MagicMock()
        r.__enter__.return_value.read.return_value = data
        return r

    def test_transport_timeout_reuses_same_immutable_object_once(self):
        import base64
        import json
        import urllib.error
        self.open.side_effect = [
            urllib.error.URLError(TimeoutError()),
            self.response(json.dumps({"sha": self.pin, "encoding": "base64",
                "content": base64.b64encode(self.data).decode()}).encode()),
        ]
        self.assertEqual(self.c.fetch_public(*self.args), self.data)
        self.assertEqual(self.open.call_count, 2)
        self.sleep.assert_called_once_with(90)
        self.assertIn(self.pin, self.open.call_args.args[0].full_url)

    def test_exhausted_timeout_never_attempts_third_call(self):
        self.open.side_effect = TimeoutError()
        with self.assertRaisesRegex(RuntimeError, "PUBLIC_ENGINE_FETCH_FAILED"):
            self.c.fetch_public(*self.args)
        self.assertEqual(self.open.call_count, 2)
        self.sleep.assert_called_once_with(90)

    def test_http_denial_tls_and_unknown_never_fall_back(self):
        import ssl
        import urllib.error
        for error in (
            urllib.error.HTTPError("https://example.invalid", 403, "denied", {}, None),
            urllib.error.HTTPError("https://example.invalid", 404, "missing", {}, None),
            urllib.error.HTTPError("https://example.invalid", 429, "limited", {}, None),
            urllib.error.URLError(ssl.SSLError("TLS")),
            urllib.error.URLError("unknown"),
        ):
            with self.subTest(error=type(error).__name__):
                self.open.reset_mock()
                self.sleep.reset_mock()
                self.open.side_effect = error
                with self.assertRaisesRegex(RuntimeError, "PUBLIC_ENGINE_FETCH_FAILED"):
                    self.c.fetch_public(*self.args)
                self.open.assert_called_once()
                self.sleep.assert_not_called()

    def test_bad_digest_never_falls_back(self):
        self.open.return_value = self.response(b"wrong")
        with self.assertRaisesRegex(ValueError, "DOWNLOAD_IDENTITY_MISMATCH"):
            self.c.fetch_public(*self.args)
        self.open.assert_called_once()
        self.sleep.assert_not_called()

    def test_invalid_pin_rejected_before_network(self):
        with self.assertRaisesRegex(ValueError, "CACHE_PIN_INVALID"):
            self.c.fetch_public("a"*40, "../secret", self.pin)
        self.open.assert_not_called()
        self.sleep.assert_not_called()

    def test_raw_success_never_calls_alternate(self):
        self.open.return_value = self.response(self.data)
        self.assertEqual(self.c.fetch_public(*self.args), self.data)
        self.open.assert_called_once()
        self.sleep.assert_not_called()

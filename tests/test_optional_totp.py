"""Regression tests for DNS challenge authentication, with no real DNS calls."""
import unittest
import binascii
from unittest.mock import Mock, patch
from requests import HTTPError
from certbot_dns_mailinabox import Authenticator


class AuthenticatorTests(unittest.TestCase):
    def make_authenticator(self, seed=None):
        authenticator = object.__new__(Authenticator)
        authenticator.credentials = Mock()
        values = {
            "host": "example.invalid",
            "username": "admin@example.invalid",
            "password": "synthetic-test-password",
            "totp_secret": seed,
        }
        authenticator.credentials.conf.side_effect = values.get
        return authenticator

    def test_totp_is_not_required_by_configuration(self):
        auth = self.make_authenticator()
        auth._configure_credentials = Mock()
        auth._setup_credentials()
        required = auth._configure_credentials.call_args.args[2]
        self.assertEqual(set(required), {"host", "username", "password"})

    @patch("certbot_dns_mailinabox.TOTP")
    @patch("certbot_dns_mailinabox.delete")
    @patch("certbot_dns_mailinabox.post")
    def test_absent_and_blank_totp_omit_token(self, post, delete, totp):
        for seed in (None, ""):
            with self.subTest(seed=seed):
                auth = self.make_authenticator(seed)
                post.return_value.status_code = 200
                delete.return_value.status_code = 200
                auth._perform("example.invalid", "_acme-challenge.example.invalid", "token-a")
                auth._cleanup("example.invalid", "_acme-challenge.example.invalid", "token-a")
                self.assertEqual(post.call_args.kwargs["headers"], {})
                self.assertEqual(delete.call_args.kwargs["headers"], {})
        totp.assert_not_called()

    @patch("certbot_dns_mailinabox.TOTP")
    @patch("certbot_dns_mailinabox.delete")
    @patch("certbot_dns_mailinabox.post")
    def test_configured_totp_is_used_for_both_calls(self, post, delete, totp):
        auth = self.make_authenticator("SYNTHETIC_TEST_SEED")
        totp.return_value.now.return_value = "123456"
        post.return_value.status_code = 200
        delete.return_value.status_code = 200
        auth._perform("example.invalid", "_acme-challenge.example.invalid", "token-a")
        auth._cleanup("example.invalid", "_acme-challenge.example.invalid", "token-a")
        totp.assert_called_with("SYNTHETIC_TEST_SEED")
        self.assertEqual(totp.call_count, 2)
        self.assertEqual(post.call_args.kwargs["headers"], {"X-Auth-Token": "123456"})
        self.assertEqual(delete.call_args.kwargs["headers"], {"X-Auth-Token": "123456"})

    @patch("certbot_dns_mailinabox.delete")
    @patch("certbot_dns_mailinabox.post")
    def test_cleanup_sends_only_its_own_txt_value(self, post, delete):
        records = {"token-b"}
        response = Mock(status_code=200)
        def add(url, **kwargs):
            records.add(kwargs["data"])
            return response
        def remove(url, **kwargs):
            records.remove(kwargs["data"])
            return response
        post.side_effect = add
        delete.side_effect = remove
        auth = self.make_authenticator()
        name = "_acme-challenge.example.invalid"
        auth._perform("example.invalid", name, "token-a")
        self.assertEqual(records, {"token-a", "token-b"})
        auth._cleanup("example.invalid", name, "token-a")
        self.assertEqual(records, {"token-b"})
        self.assertEqual(delete.call_args.args[0], "https://example.invalid/admin/dns/custom/" + name + "/txt")

    @patch("certbot_dns_mailinabox.post")
    def test_invalid_real_totp_is_not_silently_bypassed(self, post):
        auth = self.make_authenticator("INVALID!")
        with self.assertRaises((ValueError, binascii.Error)):
            auth._perform("example.invalid", "_acme-challenge.example.invalid", "token-a")
        post.assert_not_called()

    @patch("certbot_dns_mailinabox.sleep")
    @patch("certbot_dns_mailinabox.post")
    def test_server_rejects_missing_totp_when_required(self, post, sleep):
        auth = self.make_authenticator()
        post.return_value.status_code = 401
        post.return_value.raise_for_status.side_effect = HTTPError("synthetic unauthorized")
        with self.assertRaises(HTTPError):
            auth._perform("example.invalid", "_acme-challenge.example.invalid", "token-a")
        self.assertEqual(post.call_count, 3)


if __name__ == "__main__":
    unittest.main()

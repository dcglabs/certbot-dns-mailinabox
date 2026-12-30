# Certbot's DNS with Mail-in-a-Box

This plugin uses the DNS-01 authentication challenge with Mail-in-a-Box's DNS
API so that TXT records can be added and removed on the fly. A sample program
invocation could be this:

```shell
certbot certonly -a dns-mailinabox \
	--dns-mailinabox-credentials credentials.ini \
	--dns-mailinabox-propagation-seconds 10 \
	-d example.com
```

Use the Mail-in-a-Box administrator account and hostname for its web administration
interface in the credentials file. The server still enforces its configured authentication.
For accounts using TOTP, provide the real Base32 TOTP secret. For accounts without
TOTP, leave `dns_mailinabox_totp_secret` blank or omit it; never use a dummy secret.
Protect the credentials file with mode `0600` and keep it out of source control.

### Version 0.1.1

TOTP is optional for both DNS challenge creation and cleanup. This makes non-TOTP
accounts compatible with newer PyOTP releases without weakening OTP validation.
Existing non-TOTP configurations must remove any dummy value, rather than substitute
another placeholder. Existing TOTP-enabled configurations continue to send a code.

### Docker

[![Docker](https://github.com/HolyHamSandwich/certbot-dns-mailinabox/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/HolyHamSandwich/certbot-dns-mailinabox/actions/workflows/docker-publish.yml)

Setup:
```bash
cp sample-credentials.ini credentials.ini

<update credentials.ini>
```

Build:
```bash
docker build -t certbot-dns-mailinabox .
```
Run:
```bash
docker run \
  -v $PWD/credentials.ini:/credentials.ini \
  -v $PWD/conf:/etc/letsencrypt \
  -v $PWD/lib:/var/lib/letsencrypt \
  -v $PWD/log:/var/log/letsencrypt \
  -it certbot-dns-mailinabox certonly \
  -n \
  --email <email> \
  --agree-tos \
  -a dns-mailinabox \
  --dns-mailinabox-credentials /credentials.ini \
  -d <domain>
```

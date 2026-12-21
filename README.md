# Is this you? — Free Registry

Account-free DNSSEC domain registry. Anyone can claim a free subdomain such as `alice.isthisyou.me` or `alice.isthisyou` from the mobile app without an account, email address, or password. Ownership is proved by holding the DNSSEC private key whose `DNSKEY` matches the parent zone `DS` record.

The same container can run a free registry for any ICANN domain or Handshake TLD.

This repository is MIT licensed.

## What v1 does

- `GET /v1/check` reports whether a name is available.
- `POST /v1/challenge` issues a short-lived Proof-of-Work challenge.
- `POST /v1/register` accepts one or two KSKs, both signing `DNSKEY`, and publishes `NS` plus SHA-256 and SHA-384 `DS` records.
- `POST /v1/renew` checks live DNSSEC on the stored nameservers, requires a strictly newer SOA serial (RFC 1982), honours a 7-day per-domain cooldown, and resets the lease to 365 days.
- `POST /v1/recover/challenge` and `POST /v1/recover` replace both `DS` records using the stand-by recovery KSK. The recovery request id lasts 5 minutes and is single-use.
- A background sweeper expires leases and optionally holds dropped names in quarantine.
- `GET /health` is the container health check.
- `GET /v1/config` returns parent zones, vetted providers, and lease settings.

`POST /v1/transfer` and `POST /v1/update-ns` are reserved for v1.1.

## Names

Every domain name in the API, configuration, and logs is lowercase ASCII without a trailing dot, for example `alice.isthisyou.me`. Inputs are trimmed, converted with IDNA UTS #46, and stored in that form.

A registrable name is a single label under a configured parent zone. Labels use letters, digits, and hyphens, and must not start or end with a hyphen. Reserved labels such as `www` and `mail` are refused.

## Registration

1. The app calls `GET /v1/check?domain=alice.isthisyou.me`.
2. The app calls `POST /v1/challenge` and searches for a counter whose SHA-256 digest of `request_id:domain:counter` has the required leading zero bits.
3. The app generates one hardware KSK and an optional stand-by recovery KSK, signs a minimal zone containing apex `SOA`, `NS`, and `DNSKEY`, and submits the Proof-of-Work solution to `POST /v1/register`.
4. The registry validates cheapest-first, publishes `NS` and `DS` to the parent primary, waits for commit, and returns `200 OK`.
5. The app polls the parent nameservers until the `DS` appears, then uploads the live zone to the chosen `dns-host` provider.

The `NS` RRset must equal the exact union of one or two configured vetted providers. Each KSK must use flags 257, protocol 3, and algorithm 13 or 14. Every KSK must sign the `DNSKEY` RRset.

## Renewal

After uploading a refreshed zone, the app calls `POST /v1/renew` with `{"domain":"alice.isthisyou.me"}`. If the domain was renewed within `renew_cooldown_days` (default 7), the registry returns the current expiry with `"renewed": false` and does not query DNS. Otherwise it queries the stored nameservers for `DNSKEY` and `SOA`, checks the `DNSKEY` against the stored `DS`, verifies the SOA signature, and requires a strictly newer serial.

## Recovery

The stand-by KSK is derived from a passphrase and a private salt file. The derivation is frozen as `v: 1`:

1. Normalise the domain to lowercase ASCII and the passphrase to UTF-8 NFC.
2. `seed = Argon2id(password=passphrase, salt=salt || 0x00 || domain, m=65536 KiB, t=3, p=1, len=32)`.
3. `okm = HKDF-SHA256(ikm=seed, salt="", info="isthisyou-recovery-ksk-v1", len=48)`, then `d = (int_be(okm) mod (n-1)) + 1` on P-256.
4. Encode `Q = d·G` as DNSKEY flags 257, protocol 3, algorithm 13.

`tools/derive_recovery_ksk.py` is the reference implementation. `tests/data/recovery_ksk_vectors.json` holds interoperability vectors.

Recovery proof payload:

```
ity-recover-v1
<request_id>
<domain>
<sha256 hex of canonical signed_zone>
```

Canonical `signed_zone` JSON uses sorted keys, UTF-8, and no extra whitespace. `proof_signature` is base64 of the raw ECDSA `r || s` value.

On success the registry replaces both `DS` records, updates `NS` if it changed, and resets the lease.

## Parent zone

Configure each parent with `parent_ns` and either `knot_socket` or RFC 2136 `server` (and optional `tsig_key_file`). The registry waits for the parent primary commit before returning `200 OK`. Serve the parent through `is-this-you-dnssec-proxy` so online signing uses synthetic minimal `NSEC`. Keep the parent SOA minimum short (60 seconds is recommended).

## Run

```sh
./dkmk
docker run -d --name registry \
  --read-only --shm-size=64m --cap-add NET_BIND_SERVICE \
  -p 80:80 \
  -v registry-data:/opt/data \
  -v "$PWD/deploy/config.example.yaml:/opt/data/etc/config.yaml:ro" \
  is-this-you-registry
```

The container speaks plain HTTP on port 80. Put a TLS shedder in front. Persistent state is `/opt/data`. Configuration is `/opt/data/etc/config.yaml`. `parent_zones` and `vetted_providers` are required. DS digest algorithms are hard-coded as SHA-256 then SHA-384.

See `docker-README.md` for the image layout and `openapi.yaml` for the HTTP contract.

## Development

```sh
python3 -m pip install -r requirements-dev.txt
ruff check src tests tools gunicorn.conf.py
python3 -m yapf --diff --recursive src tests tools gunicorn.conf.py
python3 -m pytest tests
```

# Phase 6 exit: manual UAT

The brief's §4 persona walkthroughs on the all-Rust build (plan §6 and §8.2), with Phase 5's GUI UAT, which is still open. Run by the user; the phase is closed by the user.

Dry run (2026-12-03, before this checklist): every walkthrough below was run once in the same environment, and the deployment guide corrected where it failed (`modernized/pqHSM/TRANSFORMATION_NOTES.md`, "Phase 6 exit: the UAT dry run").

## The environment

A Debian 13 container booted with systemd: the `PROFILE=all-mechanisms` build installed by `sudo make install` (the service exists only in that profile, DIV-081), the OpenSSL FIPS provider, nginx terminating mTLS in front of the service, a test TLS CA with client certificates for web01, web02 and web03, and a composite CA key `root-ca` with its certificate. The GUI runs from the same container on your Wayland display, against its own token.

Built from `~/Projects/pqHSM-runs/uat` (the Containerfile and `setup.sh`, which follows `docs/DEPLOYING_THE_SERVICE.md`). On the host:

```sh
cd ~/Projects/pqHSM-runs/uat && sh ../5e/pack.sh && cp ../5e/tree.tar . && podman build -t localhost/pqhsm-uat:5f .
podman run -d --name pqhsm-uat --systemd=always --hostname uat \
    -v "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY:/run/host-wayland" localhost/pqhsm-uat:5f
podman exec pqhsm-uat /root/setup.sh          # about a minute; ends "setup: done. Service active, nginx active."
podman exec -it pqhsm-uat bash                # every block below runs in this shell, as root
```

Prepared on 2026-12-03: `pqhsm-uat` is running with `setup.sh` done, so the UAT starts at the last line. To start again from nothing: `podman rm -f pqhsm-uat`, then the second and third lines. Afterwards: `podman rm -f pqhsm-uat`.

`/root/uat-pins` holds the user and SO PINs, so that you can act as the CA operator. That is the UAT's convenience; on a real host the user PIN lives only in the encrypted credential.

---

## A. A business application gets a document signed

*Persona: relying application. The client is `curl` with web01's certificate, through nginx.*

```bash
cd /root/pki; C="--cacert tlsca.pem --cert web01.pem --key web01.key"
journalctl -u pqhsm-service --no-pager | grep -E 'policy loaded|listening on'
head -c 1000 /dev/urandom > message.bin
curl -s $C https://ca.example/sign -H 'X-FHSM-Key: tls-web01' --data-binary @message.bin -o sig.bin -w '%{http_code}\n'
SIG=$(stat -c%s sig.bin); echo "signature: $SIG bytes"
cat sig.bin message.bin | curl -s $C https://ca.example/verify -H 'X-FHSM-Key: tls-web01' \
    -H "X-FHSM-Signature-Length: $SIG" --data-binary @- -o /dev/null -w 'verify: %{http_code}\n'
```

| Step | Expected | Result |
|---|---|---|
| A1 The service started on its encrypted credential and logged in | `policy loaded, 2 rule(s)` and `listening on /run/fhsm/service.sock, uid 33 only` | |
| A2–A4, A6 The application posts data; policy checked; signed; returned | `200`, a signature of 3 373 bytes (composite ML-DSA-65 + Ed25519) | |
| The signature checks | `verify: 200` | |

The refusals, which are the reason the walkthrough exists:

```bash
curl -s $C https://ca.example/sign -H 'X-FHSM-Client-Subject: CN=web02,O=Example,C=FR' \
    -H 'X-FHSM-Key: tls-web02' --data-binary @message.bin -o /dev/null -w 'claims web02: %{http_code}\n'
curl -s $C https://ca.example/sign -H 'X-FHSM-Key: tls-web02' --data-binary @message.bin -o a.out -w 'web02 key: %{http_code}\n'
curl -s $C https://ca.example/sign -H 'X-FHSM-Key: no-such-key' --data-binary @message.bin -o b.out -w 'no such key: %{http_code}\n'
cmp a.out b.out && echo "the two refusals are identical"
curl -s --cacert tlsca.pem --cert web03.pem --key web03.key https://ca.example/sign \
    -H 'X-FHSM-Key: tls-web01' --data-binary @message.bin -o /dev/null -w 'web03, not in the policy: %{http_code}\n'
python3 -c 'b=bytearray(open("message.bin","rb").read()); b[10]^=1; open("bad.bin","wb").write(b)'
cat sig.bin bad.bin | curl -s $C https://ca.example/verify -H 'X-FHSM-Key: tls-web01' \
    -H "X-FHSM-Signature-Length: $SIG" --data-binary @- -o /dev/null -w 'altered message: %{http_code}\n'
```

| Step | Expected | Result |
|---|---|---|
| A3 A client cannot name itself | `claims web02: 403` (200 would mean the proxy lets the client choose its identity) | |
| A3 A key the caller does not own, and a key nobody owns | both `403`, and "the two refusals are identical" | |
| A3 A subject the policy does not list | `403` | |
| A signature over other data | `altered message: 422` | |

## B. A PKI operator issues a certificate

*Persona: CA administrator, with the CA's composite key `root-ca` on the token.*

```bash
cd /var/lib/freehsm/ca; . /root/uat-pins; export PQHSM_PIN
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /root/web04.key -out web04.csr \
    -subj "/C=FR/O=Example/CN=web04.example" 2>/dev/null && chown freehsm: web04.csr
sudo -u freehsm --preserve-env=PQHSM_PIN env PQHSM_TOKENS_DIR=/var/lib/freehsm/tokens \
    /opt/freehsm/bin/pqhsm-ca issue --label root-ca --ca-cert root-ca.der --csr web04.csr \
    --san "DNS:web04.example" --crl-url "http://ca.example/root.crl" --days 365 --out web04.crt --pem \
    --module /opt/freehsm/lib/libpqhsm.so; echo "issue rc=$?"
openssl x509 -in web04.crt -noout -subject -issuer -serial -ext subjectAltName,crlDistributionPoints
```

| Step | Expected | Result |
|---|---|---|
| B1–B3 The tool loads the module, opens a session, logs in | `issue rc=0` | |
| B4 Built and signed by the CA key | subject `CN = web04.example`, issuer `CN = Example Root CA`, the SAN and the CRL URL. The signature is composite, which OpenSSL cannot check (`docs/FHSM_CA.md`, Limitations) | |
| B5 Written out and audited | `web04.crt` exists; the log entries are checked in D | |

## C. A relying party checks whether a certificate was revoked

*Persona: any client validating a certificate. OCSP over plain HTTP, on the service's public listener.*

```bash
cd /var/lib/freehsm/ca
curl -s http://ca.example/certificates -o /root/served-ca.der -w 'certificates: %{http_code} %{content_type}\n'
cmp /root/served-ca.der root-ca.der && echo "the served certificate is the CA's"
Q() { openssl ocsp -issuer /root/served-ca.der -url http://ca.example/ocsp -noverify -resp_text "$@" 2>&1 | grep -E 'Response Status|Cert Status|Revocation Reason|Error querying'; }
echo "-- before"; Q -cert web04.crt
S=$(openssl x509 -in web04.crt -noout -serial | cut -d= -f2)
sudo -u freehsm /opt/freehsm/bin/pqhsm-ca revoke --db rev.db --serial "$S" --reason keyCompromise; echo "revoke rc=$?"
echo "-- after"; Q -cert web04.crt
echo "-- another CA's certificate"; openssl ocsp -issuer /root/pki/tlsca.pem -cert /root/pki/web01.pem -url http://ca.example/ocsp -noverify -resp_text 2>&1 | grep -E 'Cert Status'
curl -s -o /dev/null -w 'GET /ocsp: %{http_code}\n' http://ca.example/ocsp
```

| Step | Expected | Result |
|---|---|---|
| The CA certificate is published | `certificates: 200 application/pkix-cert`, and it is the CA's | |
| Before revocation | `Response Status: successful`, `Cert Status: good` | |
| C1 The operator revokes | `pqhsm-ca: recorded. 1 revoked in total.`, `revoke rc=0` | |
| C2–C5 The client asks; the database is read; signed; returned | `Cert Status: revoked`, `Revocation Reason: keyCompromise`, with no restart | |
| A certificate this CA did not issue | `Cert Status: unknown` | |
| The GET form | `405` (POST only, documented) | |

OpenSSL cannot parse the composite issuer key, so `Error querying OCSP responder` in place of a status means the query never reached a usable answer: record what it printed. The signature itself is not checked here (`-noverify`); OpenSSL cannot check a composite one (`docs/FHSM_CA.md`, "What a verifier sees").

## D. An auditor verifies the HSM's activity record

*Persona: auditor. The standalone verifier, over every log the token directory holds.*

```bash
T=/var/lib/freehsm/tokens
K=$(sudo -u freehsm od -An -tx1 -v $T/audit.key | tr -d ' \n')
ls -l $T/audit.key
sudo -u freehsm /opt/freehsm/bin/pqhsm-audit verify $T "$K"; echo "verify rc=$?"
sudo -u freehsm sh -c "cat $T/audit.log.*" | python3 -c '
import sys, json, collections
L = [json.loads(l) for l in sys.stdin]
print(dict(collections.Counter(e["event"] for e in L)))
print("service signatures:", [e["actor"] for e in L if e["event"] == "sign" and e["actor"]])
print("refusals:", [(e["actor"], e["params"]["reason"]) for e in L if e["event"] == "request_refused"])'
mkdir -p /root/tamper; sudo -u freehsm cat $T/audit.log.000001 > /root/tamper/audit.log.000001
sed -i '2s/"result":"OK"/"result":"KO"/' /root/tamper/audit.log.000001
/opt/freehsm/bin/pqhsm-audit verify /root/tamper/audit.log.000001 "$K"; echo "altered rc=$?"
```

| Step | Expected | Result |
|---|---|---|
| D1 Every login, key use and admin action appended | events include `login_ok`, `object_create`, `service_start`, `sign`, `verify`, `request_refused`; the service's signatures name `CN=web01,O=Example,C=FR` (the tools' own signatures, in B, have no actor and are not listed); the refusals name web01 and web03, each with reason `not_authorised` | |
| D2 The chaining key is kept apart | `audit.key`, mode 0600, owner freehsm (sealed to a TPM only on a host that has one: not this container) | |
| D3 The verifier over the log | `contiguous, every chain intact`, `verify rc=0` | |
| A record altered | `HMAC mismatch (record altered)`, `altered rc=1` | |

---

## E. The GUI (Phase 5's UAT, on the Rust build)

From a second terminal on the host, while the container runs:

```sh
podman exec -it -w /root -e WAYLAND_DISPLAY=/run/host-wayland -e XDG_RUNTIME_DIR=/run/uat-xdg \
    -e PQHSM_TOKENS_DIR=/root/gui-tokens pqhsm-uat \
    sh -c 'install -d -m 0700 /run/uat-xdg && exec fhsm-gui'
```

Its token is not the service's: label `gui`, user PIN `gui-user-pin`, ECDSA P-384 keys `ca` and `web`, and the CA certificate `/root/gui-ca.der`. Module path in the window: `/opt/freehsm/lib/libpqhsm.so`.

| # | Do | Expected | Result |
|---|---|---|---|
| E1 | Load the module; log in with `gui-user-pin` | the token `gui` and its four objects listed; the call log shows the calls | |
| E2 | Operator mode, CA tab: key `ca`, certificate `/root/gui-ca.der`, database `/root/gui.db`, CRL file `/root/gui.crl`, URL `http://ca.example/gui.crl`; publish the first CRL | the CRL file appears; the tab shows its `nextUpdate` | |
| E3 | Issue tab: the request `/var/lib/freehsm/ca/web04.csr` from walkthrough B | a certificate written, carrying the CRL URL | |
| E4 | Revoke tab: that certificate, **Revoke and publish** | recorded and a new CRL published, its number one higher | |
| E5 | In the container, `flock -x /root/gui.db sleep 20` held; Revoke and publish | waits about 10 s, refuses; the database unchanged. Released at about 5 s instead: recorded | |
| E6 | The same with the CRL; OCSP (exploration mode) under `flock -s` and then `flock -x` | CRL as E5; OCSP does not wait under `-s`, waits and refuses under `-x` | |
| E7 | A GUI CRL, then `pqhsm-ca crl` on the same database, then the GUI again | distinct, increasing CRL numbers | |
| E8 | Revoke and publish with the lock taken after the revoke (`flock -x /root/gui.db sleep 20` started as soon as you click) | "Recorded, but not published: …", the CRL number advanced; the view shows the next number | |
| E9 | Revoke on a new database name | the file appears; a failed CRL on a new name leaves it holding number 1 | |
| E10 | Close the window during a lock wait | ignored until the job ends, then closes cleanly | |

Phase 5's seventh step ("the pure-C build: the same steps show no waiting") no longer applies: the C build is retired (slice 5d).

---

## Verdict

| | |
|---|---|
| Walkthroughs A–D | |
| GUI E1–E10 | |
| Deviations, with what was seen | |
| Phase 5 closed | |
| Phase 6 closed | |

# Verybin CLI

Minimal encrypted-paste CLI for [verybin.com](https://www.verybin.com/).
Pure Go, zero runtime dependencies — a single static binary for Linux and macOS.

Data is encrypted **client-side** (AES-256-GCM, PBKDF2-HMAC-SHA256) exactly
like the verybin web frontend (SJCL-compatible wire format); the
server never sees plaintext or the key. The decryption key lives only in the
URL fragment, which is never sent to the server.

## Install

One-liner (Linux and macOS, amd64/arm64; verifies the SHA256 checksum, uses sudo only when needed):

```sh
curl -fsSL https://github.com/verybin-cli/verybin/releases/latest/download/install.sh | sh
```

Manual install:

```sh
curl -fsSLO https://github.com/verybin-cli/verybin/releases/latest/download/verybin-linux-amd64
sudo install -m 755 verybin-linux-amd64 /usr/local/bin/verybin
verybin --version
```

Replace `verybin-linux-amd64` with the asset for your platform:
`verybin-linux-arm64`, `verybin-darwin-amd64`, or `verybin-darwin-arm64`
(Apple Silicon). Set `VERYBIN_INSTALL_DIR` to install somewhere other than
`/usr/local/bin`.

## Usage

```sh
echo "Hello verybin" | verybin                     # from a pipe (default: expires in 1 day)
tail -n 30 /var/log/apache2/error.log | verybin    # log to shareable link
verybin < error.log                                # from a file
verybin --expire 1week error.log                   # 5min|1hour|1day|1week|1month|1year|never
cat secret.txt | verybin --password                # interactive prompt, never in argv/history
cat secret.txt | verybin --burn                    # burn after reading
cat error.log | verybin --json                     # {"url":...,"id":...,"deletetoken":...}
```

The URL is printed to stdout only; errors go to stderr with a non-zero exit
code, so it composes cleanly in pipelines:

```sh
tail -n 100 /var/log/syslog | verybin | xargs -I {} echo "Paste: {}"
tail -n 100 /var/log/syslog | verybin > paste-url.txt
```

## Safety defaults

- refuses empty input; prints help when stdin is a terminal (won't hang waiting)
- 5 MiB client-side upload limit; rejects non-UTF-8 input (binary not supported)
- defaults to 1-day expiry to limit exposure of sensitive logs
- never writes plaintext temp files; the key is only ever printed once, to stdout
- `--server` must be HTTPS (localhost exempt); redirects are followed only
  within the same HTTPS host, and certificate verification is always on
- passwords are typed interactively on the TTY, never passed via argv

## Credentials in output

- The paste URL contains the decryption key — anyone holding it can read the
  paste. Treat it like a secret.
- `--json` additionally prints the server's `deletetoken`, which can delete
  the paste. Keep JSON output private.

## Burn after reading

`--burn` pastes self-destruct on first successful view. Link-preview bots
(chat apps, mail scanners) fetch URLs automatically and can consume a burn
paste before the recipient opens it. Prefer `--expire` for links shared in
places that generate previews.

## Build

```sh
./build.sh   # produces dist/: verybin-linux-{amd64,arm64}, install.sh, SHA256SUMS
```

Requires Go ≥ 1.24. Cross-compilation is pure Go (`CGO_ENABLED=0`), no
sysroot needed.

## Release

Releases are automated: pushing a `vX.Y.Z` tag triggers GitHub Actions to run
`build.sh` and publish a release with `install.sh`, both binaries and
`SHA256SUMS` as assets (`releases/latest/download/...` always resolves to the
newest release). A custom domain such as `verybin-cli.com` is just DNS/GitHub
Pages in front of the same script — the installer doesn't change.

## Notes

- The client upload limit is local; the server may enforce its own smaller
  limits and expiry caps — its error message is passed through verbatim.
- `probe.mjs` is the standalone Node script used to verify the wire format
  against verybin.com end-to-end (upload → browser decrypt).

## License

MIT — see [LICENSE](LICENSE).

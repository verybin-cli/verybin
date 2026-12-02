// verybin — minimal encrypted-paste CLI for verybin.com (PrivateBin client).
//
// Wire format, verified end-to-end against verybin.com's own frontend
// (see probe.mjs and .refs/pb121/ for the JS references):
//
//	key    = 32 random bytes, base64 (SJCL-style, padded) → URL fragment
//	PBKDF2 = HMAC-SHA256 over the key STRING (+ hex(sha256(password)) if set),
//	         salt 8 random bytes, 10000 iterations (SJCL default 1E4), 32-byte key
//	cipher = AES-256-GCM, IV 16 random bytes, 128-bit tag appended to ct
//	plain  = base64(raw-deflate(utf8(text)))  (PrivateBin's compress())
//	POST   = form-urlencoded: data (SJCL JSON), expire, formatter,
//	         burnafterreading, opendiscussion; X-Requested-With: JSONHttpRequest
package main

import (
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/term"
)

const (
	version       = "0.1.7"
	defaultServer = "https://www.verybin.com/"
	iterations    = 10000 // SJCL default iter 1E4 — must match the site's frontend
)

// ponytail: client-side cap only; verybin's real server limit is unknown.
// Raise it if the server proves more generous.
const maxSize = 5 << 20 // 5 MiB

// verybin.com's server silently falls back to its default expiry (one month)
// for unknown values, so the CLI rejects anything it doesn't list. This set
// mirrors the options verybin.com's frontend offers.
var validExpires = map[string]bool{
	"5min": true, "1hour": true, "1day": true,
	"1week": true, "1month": true, "1year": true, "never": true,
}

var validFormats = map[string]bool{"plaintext": true, "sourcecode": true, "markdown": true}

// sjcl is the exact JSON layout produced by sjcl.encrypt (PrivateBin 1.2.x
// parses this blob back with sjcl.decrypt, so all fields must be present).
type sjcl struct {
	IV     string `json:"iv"`
	V      int    `json:"v"`
	Iter   int    `json:"iter"`
	KS     int    `json:"ks"`
	TS     int    `json:"ts"`
	Mode   string `json:"mode"`
	Adata  string `json:"adata"`
	Cipher string `json:"cipher"`
	Salt   string `json:"salt"`
	CT     string `json:"ct"`
}

type serverResponse struct {
	Status      int    `json:"status"`
	ID          string `json:"id"`
	Message     string `json:"message"`
	DeleteToken string `json:"deletetoken"`
}

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "Error: "+format+"\n", args...)
	os.Exit(1)
}

// isRetryableConnectError reports whether err happened before the request was
// sent (DNS, TCP dial, TLS handshake), so a retry cannot duplicate a paste.
// TLS handshake timeouts are not wrapped in net.OpError, hence the string check.
func isRetryableConnectError(err error) bool {
	if strings.Contains(err.Error(), "TLS handshake timeout") {
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "dial"
}

func usage(w io.Writer, f *flag.FlagSet) {
	fmt.Fprintf(w, `Verybin CLI %s — client-side encrypted pastes to verybin.com

Usage:
  echo "secret" | verybin [flags]
  verybin [flags] FILE

Flags:
`, version)
	f.SetOutput(w)
	f.PrintDefaults()
	fmt.Fprint(w, `
Examples:
  tail -n 30 /var/log/syslog | verybin
  verybin --expire 1week error.log
  cat secret.txt | verybin --password
  cat error.log | verybin --json

The paste URL (containing the decryption key) is printed to stdout only;
errors go to stderr with a non-zero exit code.
`)
}

// encrypt produces the SJCL JSON blob for the paste body, and the key string
// for the URL fragment.
func encrypt(text, password string) (blob string, keyStr string) {
	keyRaw := make([]byte, 32)
	if _, err := rand.Read(keyRaw); err != nil {
		die("generate key: %v", err)
	}
	keyStr = base64.StdEncoding.EncodeToString(keyRaw)

	pbkdfInput := keyStr
	if password != "" {
		sum := sha256.Sum256([]byte(password))
		pbkdfInput += hex.EncodeToString(sum[:]) // frontend: key + hex(sha256(pw))
	}

	salt := make([]byte, 8)
	if _, err := rand.Read(salt); err != nil {
		die("generate salt: %v", err)
	}
	key, err := pbkdf2.Key(sha256.New, pbkdfInput, salt, iterations, 32)
	if err != nil {
		die("derive key: %v", err)
	}

	// compress(): Base64(RawDeflate(utf8))
	var z bytes.Buffer
	fw, _ := flate.NewWriter(&z, flate.DefaultCompression)
	if _, err := fw.Write([]byte(text)); err != nil {
		die("compress: %v", err)
	}
	if err := fw.Close(); err != nil {
		die("compress: %v", err)
	}
	// compress(): deflate, then Base64.toBase64 — which on verybin (base64-2.4.5)
	// is btoa(utob(u)): every byte ≥ 0x80 is UTF-8-escaped before base64, and
	// Base64.fromBase64 UTF-8-decodes after atob. Skipping this escaping
	// corrupts any paste whose compressed stream contains high bytes.
	var utob strings.Builder
	utob.Grow(len(z.Bytes()) * 3 / 2)
	for _, b := range z.Bytes() {
		if b < 0x80 {
			utob.WriteByte(b)
		} else {
			utob.WriteRune(rune(b)) // rune(b) for 0x80..0xFF encodes as 2 UTF-8 bytes
		}
	}
	plain := base64.StdEncoding.EncodeToString([]byte(utob.String()))

	// AES-256-GCM, 16-byte IV, tag appended (Go's Seal appends the tag).
	block, err := aes.NewCipher(key)
	if err != nil {
		die("aes: %v", err)
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, 16)
	if err != nil {
		die("gcm: %v", err)
	}
	iv := make([]byte, 16)
	if _, err := rand.Read(iv); err != nil {
		die("generate iv: %v", err)
	}
	ct := gcm.Seal(nil, iv, []byte(plain), nil)

	b64 := base64.StdEncoding.EncodeToString
	out, err := json.Marshal(sjcl{
		IV: b64(iv), V: 1, Iter: iterations, KS: 256, TS: 128,
		Mode: "gcm", Adata: "", Cipher: "aes",
		Salt: b64(salt), CT: b64(ct),
	})
	if err != nil {
		die("marshal: %v", err)
	}
	return string(out), keyStr
}

func readPassword() string {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		die("password needs a terminal: %v", err)
	}
	defer tty.Close()
	fmt.Fprint(tty, "Password: ")
	pw, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	if err != nil {
		die("read password: %v", err)
	}
	return string(pw)
}

func main() {
	f := flag.NewFlagSet("verybin", flag.ContinueOnError)
	f.SetOutput(os.Stderr)
	f.Usage = func() { usage(os.Stderr, f); os.Exit(2) }
	help := f.Bool("help", false, "show this help and exit")
	expire := f.String("expire", "1day", `paste lifetime: 5min|1hour|1day|1week|1month|1year|never`)
	format := f.String("format", "plaintext", `syntax highlighting: plaintext|sourcecode|markdown`)
	server := f.String("server", defaultServer, "PrivateBin instance base URL (HTTPS only, localhost exempt)")
	passwordFlag := f.Bool("password", false, "prompt for a password (interactive, never via argv)")
	burn := f.Bool("burn", false, "burn after reading")
	jsonOut := f.Bool("json", false, "print {url,id,deletetoken} JSON instead of the bare URL")
	showVersion := f.Bool("version", false, "print version")
	if err := f.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	if *showVersion {
		fmt.Println("verybin " + version)
		return
	}
	if *help {
		usage(os.Stdout, f)
		return
	}
	if *expire == "" || !validExpires[*expire] {
		die("invalid --expire %q (want 5min, 1hour, 1day, 1week, 1month, 1year or never; verybin.com silently applies a 30-day default to unknown values)", *expire)
	}
	if !validFormats[*format] {
		die("invalid --format %q (want plaintext, sourcecode or markdown)", *format)
	}
	if f.NArg() > 1 {
		fmt.Fprintln(os.Stderr, "Error: at most one input file")
		usage(os.Stderr, f)
		os.Exit(2)
	}

	password := ""
	if *passwordFlag {
		password = readPassword()
	}

	// stdin is a terminal and no file was given — nobody is piping anything.
	if f.NArg() == 0 && term.IsTerminal(int(os.Stdin.Fd())) {
		usage(os.Stderr, f)
		os.Exit(2)
	}

	// One limited read for both stdin and files: a multi-GB file arg must not
	// be slurped into memory before the size check.
	readLimited := func(r io.Reader, what string) []byte {
		data, err := io.ReadAll(io.LimitReader(r, maxSize+1))
		if err != nil {
			die("read %s: %v", what, err)
		}
		if len(data) > maxSize {
			die("input exceeds %d MiB client limit; split it into smaller pastes", maxSize>>20)
		}
		return data
	}

	var data []byte
	if f.NArg() == 1 {
		file, err := os.Open(f.Arg(0))
		if err != nil {
			die("open %s: %v", f.Arg(0), err)
		}
		data = readLimited(file, f.Arg(0))
		file.Close()
	} else {
		data = readLimited(os.Stdin, "stdin")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		die("refusing to upload empty input")
	}
	if !utf8.Valid(data) {
		die("input is not valid UTF-8 text (attachments/binary are not supported)")
	}

	blob, keyStr := encrypt(string(data), password)

	form := url.Values{}
	form.Set("data", blob)
	form.Set("expire", *expire)
	form.Set("formatter", *format)
	form.Set("burnafterreading", bool01(*burn))
	form.Set("opendiscussion", "0")

	base, err := url.Parse(*server)
	if err != nil {
		die("invalid --server: %v", err)
	}
	if base.User != nil {
		die("--server must not contain username or password")
	}
	host := base.Hostname()
	if base.Scheme != "https" && host != "localhost" && host != "127.0.0.1" && host != "::1" {
		die("--server must use HTTPS (got %s://); plaintext HTTP would leak the ciphertext and metadata", base.Scheme)
	}
	// Only follow same-host redirects: a compromised server must not be able
	// to forward the encrypted blob anywhere else.
	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Host != via[0].URL.Host || req.URL.Scheme != "https" {
				return fmt.Errorf("server redirected to %s; not following", req.URL)
			}
			if len(via) >= 3 {
				return fmt.Errorf("stopped after 3 redirects")
			}
			return nil
		},
	}
	req, err := http.NewRequest(http.MethodPost, base.String(), strings.NewReader(form.Encode()))
	if err != nil {
		die("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Requested-With", "JSONHttpRequest")
	req.Header.Set("User-Agent", "verybin-cli/"+version)

	// Retry once on DNS/TCP dial and TLS handshake errors only — these happen
	// before the request is sent, so the server cannot have created a paste.
	// A failure later (read/write/reset) may have already produced a paste;
	// retrying those could create duplicates.
	var resp *http.Response
	for attempt := 1; ; attempt++ {
		req.Body = io.NopCloser(strings.NewReader(form.Encode()))
		resp, err = client.Do(req)
		if err == nil {
			break
		}
		if attempt >= 2 || !isRetryableConnectError(err) {
			die("unable to connect to %s: %v", base.Host, err)
		}
		fmt.Fprintf(os.Stderr, "unable to connect to %s (%v), retrying...\n", base.Host, err)
		time.Sleep(2 * time.Second)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		die("read response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		die("server returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var out serverResponse
	if err := json.Unmarshal(body, &out); err != nil {
		die("parse response: %v (%s)", err, strings.TrimSpace(string(body)))
	}
	if out.Status != 0 || out.ID == "" {
		msg := out.Message
		if msg == "" {
			msg = "server rejected the paste"
		}
		die("%s", msg)
	}

	url := base.String() + "?" + out.ID + "#" + keyStr
	if *jsonOut {
		res, _ := json.Marshal(struct {
			URL         string `json:"url"`
			ID          string `json:"id"`
			DeleteToken string `json:"deletetoken,omitempty"`
		}{url, out.ID, out.DeleteToken})
		fmt.Println(string(res))
	} else {
		fmt.Println(url)
	}
}

func bool01(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

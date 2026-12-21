package smallca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// stepCACSR writes a CSR shaped like the one step-ca's intermediate setup
// produces: an ECDSA P-256 key, and its own requested extensions (CA:TRUE with
// no path length, keyUsage digitalSignature, a DNS and a URI SAN). None of
// those requests may reach the signed certificate.
func stepCACSR(t *testing.T, path string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bc, _ := asn1.Marshal(struct {
		IsCA bool `asn1:"optional"`
	}{true})
	ku, _ := asn1.Marshal(asn1.BitString{Bytes: []byte{0x80}, BitLength: 1}) // digitalSignature
	u, _ := url.Parse("spiffe://example.test/ca")
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "Example Intermediate CA", Organization: []string{"Example"}},
		DNSNames: []string{"ca.example.test"},
		URIs:     []*url.URL{u},
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: bc},
			{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: ku},
		},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readTestCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	c, err := readCert(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestSignStepCACSR is the step-ca pairing recipe from docs/howto/step-ca-pairing.md.
func TestSignStepCACSR(t *testing.T) {
	dir := initRoot(t)
	work := t.TempDir()
	csr := filepath.Join(work, "intermediate.csr")
	stepCACSR(t, csr)
	certOut := filepath.Join(work, "intermediate.crt")
	m := mustRun(t, testPass, "intermediate", "sign", "--root-dir", dir, "--csr", csr, "--cert-out", certOut,
		"--path-len", "0", "--permitted-dns", "example.test", "--permitted-ip", "192.0.2.0/24",
		"--not-after", "90d", "--password-stdin")
	if m["changed"] != true || m["ip_constraints_defaulted"] != nil {
		t.Fatalf("sign output %v", m)
	}
	c := readTestCert(t, certOut)

	if !c.IsCA || c.MaxPathLen != 0 || !c.MaxPathLenZero {
		t.Errorf("want CA with path length 0, got IsCA=%v MaxPathLen=%d", c.IsCA, c.MaxPathLen)
	}
	if !slices.Equal(c.PermittedDNSDomains, []string{"example.test"}) ||
		!slices.Equal(ipStrings(c.PermittedIPRanges), []string{"192.0.2.0/24"}) || len(c.ExcludedIPRanges) != 0 {
		t.Errorf("constraints dns=%v ip=%v excluded=%v", c.PermittedDNSDomains, c.PermittedIPRanges, c.ExcludedIPRanges)
	}
	if want := time.Now().Add(90 * 24 * time.Hour); c.NotAfter.Sub(want).Abs() > 5*time.Minute {
		t.Errorf("not after %v, want about %v", c.NotAfter, want)
	}
	if c.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign {
		t.Errorf("key usage %v copied from the CSR", c.KeyUsage)
	}
	if len(c.DNSNames)+len(c.URIs)+len(c.IPAddresses)+len(c.EmailAddresses) != 0 {
		t.Errorf("CSR SANs copied: %v %v", c.DNSNames, c.URIs)
	}
	allowed := map[string]bool{"2.5.29.19": true, "2.5.29.15": true, "2.5.29.30": true, "2.5.29.14": true, "2.5.29.35": true}
	critical := map[string]bool{}
	for _, e := range c.Extensions {
		if !allowed[e.Id.String()] {
			t.Errorf("unexpected extension %s", e.Id)
		}
		critical[e.Id.String()] = e.Critical
	}
	if !critical["2.5.29.30"] || !critical["2.5.29.19"] || !critical["2.5.29.15"] {
		t.Errorf("nameConstraints, basicConstraints and keyUsage must be critical: %v", critical)
	}
}

func TestNameConstraintDefaults(t *testing.T) {
	dns := []string{"example.test"}
	ten := mustCIDR(t, "10.0.0.0/8")
	cases := []struct {
		in        NameConstraints
		excluded  []string
		permitted []string
		defaulted bool
	}{
		{NameConstraints{}, nil, nil, false},
		{NameConstraints{PermittedDNS: dns}, []string{"0.0.0.0/0", "::/0"}, nil, true},
		{NameConstraints{PermittedDNS: dns, AnyIP: true}, nil, nil, false},
		{NameConstraints{PermittedDNS: dns, PermittedIP: ten}, nil, []string{"10.0.0.0/8"}, false},
		{NameConstraints{ExcludedIP: ten}, []string{"10.0.0.0/8"}, nil, false},
		{NameConstraints{PermittedDNS: dns, AnyIP: true, ExcludedIP: ten}, []string{"10.0.0.0/8"}, nil, false},
	}
	for i, tc := range cases {
		got, defaulted := tc.in.effective()
		if defaulted != tc.defaulted || !slices.Equal(ipStrings(got.ExcludedIP), sorted(tc.excluded)) ||
			!slices.Equal(ipStrings(got.PermittedIP), sorted(tc.permitted)) {
			t.Errorf("case %d: excluded=%v permitted=%v defaulted=%v", i, got.ExcludedIP, got.PermittedIP, defaulted)
		}
	}
}

func TestNameConstraintCheck(t *testing.T) {
	dns := []string{"example.test"}
	ten := mustCIDR(t, "10.0.0.0/8")
	for _, bad := range []NameConstraints{
		{AnyIP: true},
		{PermittedDNS: dns, AnyIP: true, PermittedIP: ten},
		{PermittedDNS: dns, ExcludedIP: ten}, // would allow every other IP
	} {
		if bad.check() == nil {
			t.Errorf("check accepted %+v", bad)
		}
	}

	var l cidrList
	if err := l.Set("10.0.0.0/8, fd00::/8"); err != nil || len(l) != 2 {
		t.Fatalf("cidrList %v %v", l, err)
	}
	for _, bad := range []string{"10.0.0.1/8", "10.0.0.0", "nonsense", "::ffff:10.0.0.0/104"} {
		if err := l.Set(bad); err == nil {
			t.Errorf("cidrList accepted %q", bad)
		}
	}

}

// TestNameConstraintFlags checks the flags reach the certificate, and that a
// DNS-only request gets the default and says so.
func TestNameConstraintFlags(t *testing.T) {
	dir := initRoot(t)
	w := t.TempDir()
	m := mustRun(t, testPass, "intermediate", "create", "--root-dir", dir, "--subject", "CN=Default IP CA",
		"--cert-out", filepath.Join(w, "d.crt"), "--key-out", filepath.Join(w, "d.key"), "--permitted-dns", "example.test", "--password-stdin")
	if m["ip_constraints_defaulted"] != true || fmt.Sprint(m["excluded_ip"]) != "[0.0.0.0/0 ::/0]" {
		t.Fatalf("default output %v", m)
	}
	m = mustRun(t, "", "certificate", "inspect", "--file", filepath.Join(w, "d.crt"), "--json")
	if ca := m["certificates"].([]any)[0].(map[string]any); fmt.Sprint(ca["excluded_ip"]) != "[0.0.0.0/0 ::/0]" {
		t.Fatalf("inspect %v", ca)
	}
	var text bytes.Buffer
	if rc := Run([]string{"certificate", "inspect", "--file", filepath.Join(w, "d.crt")}, nil, &text, io.Discard); rc != 0 ||
		!strings.Contains(text.String(), "0.0.0.0/0, ::/0") {
		t.Fatalf("inspect text rc=%d:\n%s", rc, text.String())
	}
	for _, args := range [][]string{
		{"--permitted-ip", "10.0.0.1/8"},
		{"--allow-any-ip"},
		{"--permitted-dns", "example.test", "--allow-any-ip", "--permitted-ip", "10.0.0.0/8"},
		{"--permitted-dns", "example.test", "--excluded-ip", "10.0.0.0/8"},
	} {
		argv := append([]string{"intermediate", "create", "--root-dir", dir, "--subject", "CN=Bad",
			"--cert-out", filepath.Join(w, "b.crt"), "--key-out", filepath.Join(w, "b.key"), "--password-stdin"}, args...)
		if rc, _, _ := run(t, testPass, argv...); rc == 0 {
			t.Errorf("%v accepted", args)
		}
	}
}

// TestLegacyIntermediateKept covers re-runs against CA certificates issued
// before smallca set IP constraints: DNS constraints and none on IP. With
// --allow-any-ip smallca still issues exactly that shape, so it stands in for
// an old certificate here.
func TestLegacyIntermediateKept(t *testing.T) {
	dir := initRoot(t)
	w := t.TempDir()
	create := []string{"intermediate", "create", "--root-dir", dir, "--subject", "CN=Old CA",
		"--cert-out", filepath.Join(w, "i.crt"), "--key-out", filepath.Join(w, "i.key"), "--permitted-dns", "example.test", "--password-stdin"}
	mustRun(t, testPass, append(create, "--allow-any-ip")...)
	before := readTestCert(t, filepath.Join(w, "i.crt"))

	m := mustRun(t, testPass, create...)
	if m["changed"] != false || m["warnings"] == nil || m["ip_constraints_defaulted"] != nil {
		t.Fatalf("legacy intermediate re-run %v", m)
	}
	if !readTestCert(t, filepath.Join(w, "i.crt")).Equal(before) {
		t.Fatal("legacy intermediate re-issued")
	}
	// An explicit IP flag that differs is still a mismatch, never a silent re-issue.
	if rc, _, _ := run(t, testPass, append(create, "--permitted-ip", "10.0.0.0/8")...); rc != ExitError {
		t.Fatalf("explicit IP change on an existing intermediate rc=%d", rc)
	}

	// intermediate sign keeps a legacy certificate too, and re-signs on an explicit change.
	csr := filepath.Join(w, "s.csr")
	stepCACSR(t, csr)
	sign := []string{"intermediate", "sign", "--root-dir", dir, "--csr", csr, "--cert-out", filepath.Join(w, "s.crt"),
		"--permitted-dns", "example.test", "--password-stdin"}
	mustRun(t, testPass, append(sign, "--allow-any-ip")...)
	if m = mustRun(t, testPass, sign...); m["changed"] != false || m["warnings"] == nil {
		t.Fatalf("legacy sign re-run %v", m)
	}
	if m = mustRun(t, testPass, append(sign, "--excluded-ip", "0.0.0.0/0,::/0")...); m["changed"] != true || m["warnings"] != nil {
		t.Fatalf("explicit IP exclusion did not re-sign: %v", m)
	}
	if m = mustRun(t, testPass, sign...); m["changed"] != false || m["warnings"] != nil {
		t.Fatalf("re-run after re-sign %v", m)
	}
}

func mustCIDR(t *testing.T, s string) []*net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	return []*net.IPNet{n}
}

func sorted(s []string) []string {
	out := append([]string{}, s...)
	slices.Sort(out)
	return out
}

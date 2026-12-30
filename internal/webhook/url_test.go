package webhook

import (
	"strings"
	"testing"
)

func TestCheckURL(t *testing.T) {
	long := "https://partner.test/" + strings.Repeat("a", maxURLBytes)
	for _, tc := range []struct {
		url       string
		ok, local bool // allowed normally; allowed with allowHTTP
	}{
		{"https://partner.test", true, true},
		{"https://partner.test:443/hooks?x=1", true, true},
		{"https://Partner.TEST.:8443/a%20b", true, true},
		{"https://my_host.partner.test/", true, true},
		{"https://203.0.114.5/", true, true},
		{"https://[2001:db8::1]:8443/", true, true},
		{long[:maxURLBytes], true, true},
		{"http://partner.test/", false, true},
		{"https://partner.test:8080/", false, true},
		{"http://localhost:9000/hook", false, true},

		{long[:maxURLBytes+1], false, false},
		{"", false, false},
		{"partner.test/hooks", false, false},
		{"//partner.test/hooks", false, false},
		{"ftp://partner.test/", false, false},
		{"https:partner.test", false, false},
		{"https:///hooks", false, false},
		{"https://:443/", false, false},
		{"https://user@partner.test/", false, false},
		{"https://user:pass@partner.test/", false, false},
		{"https://@partner.test/", false, false},
		{"https://partner.test/#top", false, false},
		{"https://partner.test/#", false, false},
		{"https://partner.test/a b", false, false},
		{" https://partner.test/", false, false},
		{"https://partner.test/\r\n", false, false},
		{"https://partner.test/\x7f", false, false},
		{"https://pärtner.test/", false, false},
		{"https://partner%2etest/", false, false},
		{"https://partner..test/", false, false},
		{"https://partner.test:/", false, false},
		{"https://partner.test:0/", false, false},
		{"https://partner.test:65536/", false, false},
		{"https://2130706433/", false, false},
		{"https://127.1/", false, false},
		{"https://0177.0.0.1/", false, false},
		{"https://0x7f000001/", false, false},
		{"https://0x7f.0.0.0x1/", false, false},
		{"https://127.0.0.1./", false, false},
		{"https://[127.0.0.1]/", false, false},
		{"https://[fe80::1%25en0]/", false, false},
		{"https://" + strings.Repeat("a", 64) + ".test/", false, false},
	} {
		if err := CheckURL(tc.url, false); (err == nil) != tc.ok {
			t.Errorf("CheckURL(%.60q, false) = %v", tc.url, err)
		}
		if err := CheckURL(tc.url, true); (err == nil) != tc.local {
			t.Errorf("CheckURL(%.60q, true) = %v", tc.url, err)
		}
	}
}

func TestCheckURLErrorsDoNotRepeatTheURL(t *testing.T) {
	for _, url := range []string{
		"https://token123@partner.test/", "https://partner.test/?k=token123#",
		"https://partner.test:token123/", "https://partner.test/%zztoken123",
	} {
		if err := CheckURL(url, false); err == nil || strings.Contains(err.Error(), "token123") {
			t.Errorf("%s: %v", url, err)
		}
	}
}

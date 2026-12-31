package outbounds

import (
	"net/url"
	"testing"
)

func TestNewDoHResolverURL(t *testing.T) {
	tests := []struct {
		addr, want string
	}{
		{"1.1.1.1", "https://1.1.1.1/dns-query"},
		{"1.1.1.1:8443", "https://1.1.1.1:8443/dns-query"},
		{"dns.example.com", "https://dns.example.com/dns-query"},
		{"2606:4700:4700::1111", "https://[2606:4700:4700::1111]/dns-query"},
		{"[2606:4700:4700::1111]", "https://[2606:4700:4700::1111]/dns-query"},
		{"[2606:4700:4700::1111]:8443", "https://[2606:4700:4700::1111]:8443/dns-query"},
		{"https://[2606:4700:4700::1111]/custom", "https://[2606:4700:4700::1111]/custom"},
	}
	for _, test := range tests {
		got := NewDoHResolver(test.addr, 0, "", false, nil).(*dohResolver).Resolver.URL
		if got != test.want {
			t.Errorf("NewDoHResolver(%q) URL = %q, want %q", test.addr, got, test.want)
		}
		if _, err := url.Parse(got); err != nil {
			t.Errorf("NewDoHResolver(%q) URL is invalid: %v", test.addr, err)
		}
	}
}

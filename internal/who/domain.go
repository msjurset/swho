package who

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	rdapTimeout = 3 * time.Second
	tlsTimeout  = 2 * time.Second
)

var multiPartTLDs = map[string]bool{
	"co.uk":  true,
	"org.uk": true,
	"gov.uk": true,
	"ac.uk":  true,
	"com.au": true,
	"net.au": true,
	"org.au": true,
	"co.jp":  true,
	"ne.jp":  true,
	"or.jp":  true,
	"co.nz":  true,
	"com.br": true,
	"com.cn": true,
	"co.in":  true,
	"com.mx": true,
}

// NormalizeDomain extracts the lowercase hostname and registrable root domain from a URL or domain string.
func NormalizeDomain(raw string) (host, root string) {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	} else {
		// Strip path or port if present.
		if i := strings.IndexAny(s, "/?#"); i >= 0 {
			s = s[:i]
		}
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		}
	}
	host = strings.ToLower(strings.TrimSuffix(s, "."))
	if host == "" {
		return "", ""
	}
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host, host
	}
	lastTwo := labels[len(labels)-2] + "." + labels[len(labels)-1]
	if multiPartTLDs[lastTwo] && len(labels) >= 3 {
		return host, labels[len(labels)-3] + "." + lastTwo
	}
	return host, lastTwo
}

// ProbeDomain concurrently queries RDAP for registrar/registrant info and inspects the TLS certificate.
func ProbeDomain(ctx context.Context, raw string) (*DomainInfo, *CertInfo) {
	host, root := NormalizeDomain(raw)
	if host == "" {
		return nil, nil
	}

	var domInfo *DomainInfo
	var certInfo *CertInfo
	var wg sync.WaitGroup

	wg.Add(2)
	go func() {
		defer wg.Done()
		domInfo = probeRDAP(ctx, host, root)
	}()
	go func() {
		defer wg.Done()
		certInfo = probeTLS(ctx, host)
	}()
	wg.Wait()

	return domInfo, certInfo
}

func probeRDAP(ctx context.Context, host, root string) *DomainInfo {
	pctx, cancel := context.WithTimeout(ctx, rdapTimeout)
	defer cancel()

	endpoint := fmt.Sprintf("https://rdap.org/domain/%s", url.PathEscape(root))
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")

	client := &http.Client{Timeout: rdapTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return nil
	}
	return ParseRDAP(body, host, root)
}

type rdapResponse struct {
	LDHName  string       `json:"ldhName"`
	Entities []rdapEntity `json:"entities"`
}

type rdapEntity struct {
	Roles      []string     `json:"roles"`
	VCardArray []any        `json:"vcardArray"`
	Entities   []rdapEntity `json:"entities"`
}

// ParseRDAP extracts registrar and registrant organization names from an RDAP JSON payload.
func ParseRDAP(data []byte, domain, root string) *DomainInfo {
	var doc rdapResponse
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil
	}

	info := &DomainInfo{
		Domain: domain,
		Root:   root,
	}

	var walk func(entities []rdapEntity)
	walk = func(entities []rdapEntity) {
		for _, e := range entities {
			name := extractVCardName(e.VCardArray)
			if name != "" {
				for _, role := range e.Roles {
					switch strings.ToLower(role) {
					case "registrar":
						if info.Registrar == "" {
							info.Registrar = name
						}
					case "registrant":
						if info.Registrant == "" {
							info.Registrant = name
						}
					}
				}
			}
			if len(e.Entities) > 0 {
				walk(e.Entities)
			}
		}
	}
	walk(doc.Entities)

	if info.Registrar == "" && info.Registrant == "" {
		return nil
	}
	return info
}

// extractVCardName pulls the `fn` (or fallback `org`) value from a jCard/vCard array.
func extractVCardName(vcard []any) string {
	if len(vcard) < 2 {
		return ""
	}
	props, ok := vcard[1].([]any)
	if !ok {
		return ""
	}
	var fnVal, orgVal string
	for _, rawProp := range props {
		prop, ok := rawProp.([]any)
		if !ok || len(prop) < 4 {
			continue
		}
		key, ok := prop[0].(string)
		if !ok {
			continue
		}
		val := vcardValueString(prop[3])
		if val == "" {
			continue
		}
		switch strings.ToLower(key) {
		case "fn":
			if fnVal == "" {
				fnVal = val
			}
		case "org":
			if orgVal == "" {
				orgVal = val
			}
		}
	}
	if fnVal != "" {
		return fnVal
	}
	return orgVal
}

func vcardValueString(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case []any:
		var parts []string
		for _, item := range t {
			if s, ok := item.(string); ok {
				s = strings.TrimSpace(s)
				if s != "" {
					parts = append(parts, s)
				}
			}
		}
		return strings.Join(parts, " ")
	default:
		return ""
	}
}

func probeTLS(ctx context.Context, host string) *CertInfo {
	pctx, cancel := context.WithTimeout(ctx, tlsTimeout)
	defer cancel()

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: tlsTimeout},
		Config:    &tls.Config{ServerName: host},
	}
	conn, err := dialer.DialContext(pctx, "tcp", net.JoinHostPort(host, "443"))
	if err != nil {
		return nil
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return nil
	}
	certs := tlsConn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil
	}
	leaf := certs[0]

	org := strings.Join(leaf.Subject.Organization, ", ")
	issuer := strings.Join(leaf.Issuer.Organization, ", ")
	if issuer == "" {
		issuer = leaf.Issuer.CommonName
	}

	if leaf.Subject.CommonName == "" && org == "" && issuer == "" {
		return nil
	}
	return &CertInfo{
		Host:         host,
		CommonName:   leaf.Subject.CommonName,
		Organization: org,
		Issuer:       issuer,
	}
}

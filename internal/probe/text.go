package probe

import (
	"fmt"
	"io"
	"strings"
)

// WriteText writes results in a human-readable form.
func WriteText(w io.Writer, results []Result) {
	for i, r := range results {
		if i > 0 {
			fmt.Fprintln(w)
		}
		head := fmt.Sprintf("%s  %s", r.Addr, r.Service)
		switch {
		case r.Hostname != "" && !r.Addr.IsValid():
			head = fmt.Sprintf("%s  %s", r.Hostname, r.Service)
		case r.Hostname != "":
			head = fmt.Sprintf("%s (%s)  %s", r.Hostname, r.Addr, r.Service)
		}
		if r.Server != "" {
			head += fmt.Sprintf("  (Server: %s)", r.Server)
		}
		fmt.Fprintln(w, head)
		if len(r.ReverseDNS) > 0 {
			fmt.Fprintf(w, "  Reverse DNS: %s\n", strings.Join(r.ReverseDNS, ", "))
		}
		if r.Banner != "" {
			fmt.Fprintf(w, "  Banner:      %s\n", r.Banner)
		}
		if t := r.TLS; t != nil {
			if t.StartTLS != "" {
				fmt.Fprintf(w, "  Upgrade:     %s\n", t.StartTLS)
			}
			if t.ServerName != "" {
				fmt.Fprintf(w, "  SNI:         %s\n", t.ServerName)
			}
			for _, v := range t.Versions {
				if v.Supported {
					fmt.Fprintf(w, "  %-12s yes  %s\n", v.Version+":", v.CipherSuite)
				} else {
					fmt.Fprintf(w, "  %-12s no\n", v.Version+":")
				}
			}
			var groups []string
			for _, g := range t.Groups {
				mark := "no"
				if g.Supported {
					mark = "yes"
				}
				groups = append(groups, g.Group+" "+mark)
			}
			fmt.Fprintf(w, "  Key groups:  %s\n", strings.Join(groups, ", "))
			if c := t.Certificate; c != nil {
				fmt.Fprintf(w, "  Certificate: %s, %s, %s, expires %s", c.Subject, keyDesc(c), c.SignatureAlgorithm, c.NotAfter.Format("2006-01-02"))
				if c.SelfSigned {
					fmt.Fprint(w, " (self-signed)")
				}
				fmt.Fprintln(w)
			}
		}
		if s := r.SSH; s != nil {
			fmt.Fprintf(w, "  Key exchange: %s\n", strings.Join(s.KexAlgorithms, ", "))
			fmt.Fprintf(w, "  Host keys:    %s\n", strings.Join(s.HostKeyAlgorithms, ", "))
			fmt.Fprintf(w, "  Ciphers:      %s\n", strings.Join(s.Ciphers, ", "))
			fmt.Fprintf(w, "  MACs:         %s\n", strings.Join(s.MACs, ", "))
		}
		if r.Error != "" {
			fmt.Fprintf(w, "  Error:       %s\n", r.Error)
		}
		for _, n := range r.Notes {
			fmt.Fprintf(w, "  ! %s\n", n)
		}
	}
}

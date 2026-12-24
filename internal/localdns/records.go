package localdns

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/miekg/dns"
	"github.com/pridkett/marco/internal/config"
)

func rrHeader(name string, rtype uint16, ttl uint32) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: rtype, Class: dns.ClassINET, Ttl: ttl}
}

func addressRR(name string, ip netip.Addr, ttl uint32) dns.RR {
	if ip.Is4() {
		a := ip.As4()
		return &dns.A{Hdr: rrHeader(name, dns.TypeA, ttl), A: net.IP(a[:])}
	}
	a := ip.As16()
	return &dns.AAAA{Hdr: rrHeader(name, dns.TypeAAAA, ttl), AAAA: net.IP(a[:])}
}

// RecordError describes a record or suppression problem safe to report to
// management clients.
type RecordError struct{ Message string }

func (e *RecordError) Error() string { return e.Message }

func recordError(format string, args ...any) error {
	return &RecordError{fmt.Sprintf(format, args...)}
}

// NormalizeRecord validates a single manual record and canonicalizes its identity.
// Keep a zero TTL so the record continues to inherit the configured static TTL.
func NormalizeRecord(spec config.Record) (config.Record, error) {
	record, _, err := parseRecord(spec)
	return record, err
}

func parseRecord(spec config.Record) (config.Record, netip.Addr, error) {
	var ip netip.Addr
	name, err := config.Name(spec.Name)
	if err != nil {
		return spec, ip, recordError("Invalid DNS record name %.80q.", spec.Name)
	}
	spec.Name = name
	spec.Type = strings.ToUpper(strings.TrimSpace(spec.Type))
	if spec.Public && spec.Type != "CNAME" {
		return spec, ip, recordError("Only a CNAME can use public target resolution at %s", name)
	}
	switch spec.Type {
	case "A", "AAAA":
		ip, err = netip.ParseAddr(strings.TrimSpace(spec.Value))
		if err != nil || ip.Zone() != "" || ip.Is4In6() || (spec.Type == "A") != ip.Is4() {
			return spec, ip, recordError("Invalid %s address %.80q for %s", spec.Type, spec.Value, name)
		}
		spec.Value = ip.String()
	case "CNAME", "PTR":
		target, err := config.Name(spec.Value)
		if err != nil {
			return spec, ip, recordError("Invalid %s target %.80q for %s", spec.Type, spec.Value, name)
		}
		if spec.Type == "CNAME" && target == name {
			return spec, ip, recordError("CNAME %s points to itself.", name)
		}
		spec.Value = target
	default:
		return spec, ip, recordError("Use A, AAAA, CNAME or PTR for %s", name)
	}
	return spec, ip, nil
}

func (v *View) record(spec config.Record) (dns.RR, error) {
	record, ip, err := parseRecord(spec)
	if err != nil {
		return nil, err
	}
	ttl := record.TTL
	if ttl == 0 {
		ttl = v.staticTTL
	}
	switch record.Type {
	case "PTR":
		return &dns.PTR{Hdr: rrHeader(record.Name, dns.TypePTR, ttl), Ptr: record.Value}, nil
	case "CNAME":
		return &dns.CNAME{Hdr: rrHeader(record.Name, dns.TypeCNAME, ttl), Target: record.Value}, nil
	default:
		return addressRR(record.Name, ip, ttl), nil
	}
}

func (v *View) add(rr dns.RR, public, multiplePTRs bool) error {
	h := rr.Header()
	e := v.owners[h.Name]
	if e == nil {
		e = &owner{sets: make(map[uint16][]dns.RR)}
		v.owners[h.Name] = e
	}
	set := e.sets[h.Rrtype]
	for _, old := range set {
		if dns.IsDuplicate(rr, old) {
			if h.Ttl != old.Header().Ttl || public != e.public {
				return recordError("Conflicting record settings at %s", h.Name)
			}
			return nil
		}
	}
	switch {
	case h.Rrtype == dns.TypeCNAME && len(e.sets) != 0,
		h.Rrtype != dns.TypeCNAME && len(e.sets[dns.TypeCNAME]) != 0:
		return recordError("CNAME conflicts with another record at %s", h.Name)
	case h.Rrtype == dns.TypePTR && len(set) > 0 && !multiplePTRs:
		return recordError("Multiple PTR records at %s require multiplePTRs.", h.Name)
	case len(set) > 0 && h.Ttl != set[0].Header().Ttl:
		return recordError("Conflicting TTLs in the record set at %s", h.Name)
	}
	e.sets[h.Rrtype] = append(set, rr)
	e.public = public
	return nil
}

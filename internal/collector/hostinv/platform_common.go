//go:build windows || darwin

package hostinv

import (
	"context"
	"runtime"
	"slices"
	"strings"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/hygiene"
	"scanit.local/scanit/internal/collector/sockets"
)

// network adds interfaces, listening services and their processes, from the
// net package and the platform's socket table.
func (a *Adapter) network(ctx context.Context, dev *scanitv1.DeviceSighting, usernames bool, notes *[]string) error {
	ifaces, err := a.cfg.Interfaces()
	if err != nil {
		return err
	}
	for _, in := range ifaces {
		if in.Loop {
			continue
		}
		s := &scanitv1.InterfaceSighting{Name: in.Name, Up: in.Up, Ips: in.Addrs}
		if mac, ok := hygiene.CanonMAC(in.MAC); ok {
			s.Mac = mac
		}
		dev.Interfaces = append(dev.Interfaces, s)
		if VirtualInterface(in.Name) {
			continue
		}
		if s.Mac != "" {
			dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, Value: s.Mac})
		}
		for _, cidr := range in.Addrs {
			addr, _, _ := strings.Cut(cidr, "/")
			if ip, ok := hygiene.ParseAddr(addr); ok && hygiene.Usable(ip) && !ip.IsLinkLocalUnicast() {
				dev.Identifiers = append(dev.Identifiers, &scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, Value: ip.String()})
			}
		}
	}
	redact := RedactProfile
	if usernames {
		redact = nil
	}
	snap, err := sockets.NewSource(redact).Snapshot(ctx)
	if err != nil {
		*notes = append(*notes, "listening sockets: "+hygiene.CleanString(err.Error(), 200))
		return nil
	}
	if snap.Partial {
		*notes = append(*notes, snap.Note)
	}
	procs := map[int]*scanitv1.ProcessSighting{}
	for _, l := range snap.Listeners() {
		t := scanitv1.Transport_TRANSPORT_TCP
		if l.Proto == sockets.UDP {
			t = scanitv1.Transport_TRANSPORT_UDP
		}
		addr := l.Local.Addr()
		if !addr.IsLoopback() && len(dev.Services) < hygiene.MaxServices {
			svc := &scanitv1.ServiceSighting{Transport: t, Port: uint32(l.Local.Port())}
			if !addr.IsUnspecified() {
				svc.Ip = addr.String()
			}
			dev.Services = append(dev.Services, svc)
		}
		pr, ok := snap.Procs[l.PID]
		if !ok {
			continue
		}
		p := procs[l.PID]
		if p == nil {
			p = &scanitv1.ProcessSighting{Name: pr.Name, Path: pr.Path}
			procs[l.PID] = p
		}
		if len(p.Listening) < hygiene.MaxListening {
			p.Listening = append(p.Listening, &scanitv1.ListeningSocket{Ip: addr.String(), Transport: t, Port: uint32(l.Local.Port())})
		}
	}
	pids := make([]int, 0, len(procs))
	for pid := range procs {
		pids = append(pids, pid)
	}
	slices.Sort(pids)
	for _, pid := range pids {
		dev.Processes = append(dev.Processes, procs[pid])
	}
	return nil
}

func (a *Adapter) arch() string { return runtime.GOARCH }

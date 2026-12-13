package line

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"
)

// Stats counts what Line did, per peer and per fallback reason, so the
// causes of fallbacks can be found and fixed. The server writes them to a
// status file that aliaszero doctor and aliaszero line status read.
type Stats struct {
	mu          sync.Mutex
	since       time.Time
	notLinePeer int
	peers       map[string]*peerStats
}

type peerStats struct {
	Delivered     int            `json:"delivered"`
	Failed        int            `json:"failed"`
	NotAdvertised int            `json:"not_advertised"`
	Fallbacks     map[string]int `json:"fallbacks,omitempty"`
	Received      int            `json:"received"`
	PacketsSent   uint64         `json:"packets_sent"`
	PacketsLost   uint64         `json:"packets_lost"`
	durations     []time.Duration
}

const keepDurations = 500

func (s *Stats) peer(domain string) *peerStats {
	if s.peers == nil {
		s.peers = map[string]*peerStats{}
		s.since = time.Now()
	}
	p := s.peers[domain]
	if p == nil {
		p = &peerStats{Fallbacks: map[string]int{}}
		s.peers[domain] = p
	}
	return p
}

// NotLinePeer counts a message to a domain that is not a configured peer.
// It is not a fallback: the domain was never going to get Line.
func (s *Stats) NotLinePeer() {
	s.mu.Lock()
	if s.peers == nil {
		s.peers = map[string]*peerStats{}
		s.since = time.Now()
	}
	s.notLinePeer++
	s.mu.Unlock()
}

// NotAdvertised counts a message to a configured peer that publishes no
// Line record. It went by SMTP and is not counted as a fallback.
func (s *Stats) NotAdvertised(domain string) {
	s.mu.Lock()
	s.peer(domain).NotAdvertised++
	s.mu.Unlock()
}

// Delivered records a message the peer accepted over Line. The packet
// counts are the connection's totals, so the last one is kept.
func (s *Stats) Delivered(domain string, d Delivery) {
	s.mu.Lock()
	p := s.peer(domain)
	p.Delivered++
	p.PacketsSent, p.PacketsLost = d.PacketsSent, d.PacketsLost
	p.durations = append(p.durations, d.Took)
	if len(p.durations) > keepDurations {
		p.durations = p.durations[len(p.durations)-keepDurations:]
	}
	s.mu.Unlock()
}

// Failed records a Line send that went wrong after the stream was opened.
func (s *Stats) Failed(domain string) {
	s.mu.Lock()
	s.peer(domain).Failed++
	s.mu.Unlock()
}

// Fallback records a message sent by SMTP because Line could not be used.
func (s *Stats) Fallback(domain, reason string) {
	s.mu.Lock()
	s.peer(domain).Fallbacks[reason]++
	s.mu.Unlock()
}

// Received records a message a peer or client delivered to this server.
func (s *Stats) Received(domain string) {
	s.mu.Lock()
	s.peer(domain).Received++
	s.mu.Unlock()
}

// Status is the written form of Stats.
type Status struct {
	Since       time.Time             `json:"since"`
	Written     time.Time             `json:"written"`
	NotLinePeer int                   `json:"not_line_peer"`
	Peers       map[string]PeerStatus `json:"peers"`
}

// PeerStatus is one peer's counts and delivery times.
type PeerStatus struct {
	Delivered     int            `json:"delivered"`
	Failed        int            `json:"failed"`
	NotAdvertised int            `json:"not_advertised"`
	Fallbacks     map[string]int `json:"fallbacks,omitempty"`
	Received      int            `json:"received"`
	PacketsSent   uint64         `json:"packets_sent"`
	PacketsLost   uint64         `json:"packets_lost"`
	MedianMS      float64        `json:"median_ms"`
	P99MS         float64        `json:"p99_ms"`
}

// FallbackRate is fallbacks divided by messages that tried Line.
func (p PeerStatus) FallbackRate() float64 {
	fb := 0
	for _, n := range p.Fallbacks {
		fb += n
	}
	total := fb + p.Delivered + p.Failed
	if total == 0 {
		return 0
	}
	return float64(fb) / float64(total)
}

// Snapshot returns the counts now.
func (s *Stats) Snapshot() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.since.IsZero() {
		s.since = time.Now()
	}
	st := Status{Since: s.since.UTC(), Written: time.Now().UTC(), NotLinePeer: s.notLinePeer, Peers: map[string]PeerStatus{}}
	for d, p := range s.peers {
		ps := PeerStatus{
			Delivered: p.Delivered, Failed: p.Failed, NotAdvertised: p.NotAdvertised,
			Fallbacks: map[string]int{}, Received: p.Received,
			PacketsSent: p.PacketsSent, PacketsLost: p.PacketsLost,
		}
		for k, v := range p.Fallbacks {
			ps.Fallbacks[k] = v
		}
		if len(p.durations) > 0 {
			ds := slices.Clone(p.durations)
			sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
			ps.MedianMS = ms(Quantile(ds, 0.5))
			ps.P99MS = ms(Quantile(ds, 0.99))
		}
		st.Peers[d] = ps
	}
	return st
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// Quantile returns the q quantile of sorted durations (nearest rank).
func Quantile(sorted []time.Duration, q float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	i := int(q*float64(len(sorted))+0.999999) - 1
	i = max(0, min(i, len(sorted)-1))
	return sorted[i]
}

// WriteFile writes the status as JSON, readable only by the service user.
func (s *Stats) WriteFile(path string) error {
	b, err := json.MarshalIndent(s.Snapshot(), "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".line-status-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ReadStatus reads a status file written by WriteFile.
func ReadStatus(path string) (Status, error) {
	var st Status
	b, err := os.ReadFile(path)
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal(b, &st)
}

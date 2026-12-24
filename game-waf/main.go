package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type policy struct {
	Revision string
	Entries  []gameRoute
	Enabled  bool
	Host     string
	Limit    int
	PerIP    int `json:"per_ip"`
	Rate     int
	Proxy    bool
	Motd     string
}
type snapshot struct {
	Rule policy
	Time time.Time
}
type bucket struct {
	second           int64
	attempts, active int
}
type gateway struct {
	domain, upstream string
	targets          map[string]string
	latest           atomic.Pointer[snapshot]
	online           atomic.Int64
	denied           atomic.Int64
	mu               sync.Mutex
	peers            map[string]*bucket
	swept            int64
	active           int
}

func (g *gateway) poll(base, key string) {
	client := &http.Client{Transport: &http.Transport{}, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	reload := func() {
		last := g.latest.Load()
		revision := ""
		if last != nil {
			revision = last.Rule.Revision
		}
		signal, _ := json.Marshal(map[string]any{"domain": g.domain, "online": g.online.Load(), "blocked": g.denied.Load(), "ready": last != nil, "revision": revision})
		req, err := http.NewRequest("POST", base+"/internal/game-sync", bytes.NewReader(signal))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Game-Token", key)
		res, err := client.Do(req)
		if err != nil {
			return
		}
		defer res.Body.Close()
		var p policy
		if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 450000)).Decode(&p) != nil {
			return
		}
		if p.Limit < 1 || p.Limit > 5000 || p.PerIP < 1 || p.PerIP > 100 || p.Rate < 1 || p.Rate > 100 || p.Host == "" {
			return
		}
		if last != nil && p.Revision == revision && p.Entries == nil {
			p.Entries = last.Rule.Entries
		}
		if p.Revision != "" && (len(p.Entries) < 1 || len(p.Entries) > 8) {
			return
		}
		g.latest.Store(&snapshot{p, time.Now()})
	}
	for {
		reload()
		time.Sleep(2 * time.Second)
	}
}

func (g *gateway) rule() (policy, bool) {
	v := g.latest.Load()
	if v == nil || time.Since(v.Time) > 15*time.Second {
		return policy{}, false
	}
	return v.Rule, true
}

func (g *gateway) enter(key string, p policy) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now().Unix()
	if now != g.swept {
		for ip, b := range g.peers {
			if b.active == 0 && b.second != now {
				delete(g.peers, ip)
			}
		}
		g.swept = now
	}
	if g.active >= p.Limit {
		return false
	}
	b := g.peers[key]
	if b == nil {
		if len(g.peers) >= 32768 {
			return false
		}
		b = &bucket{}
		g.peers[key] = b
	}
	if b.second != now {
		b.second = now
		b.attempts = 0
	}
	if b.attempts >= p.Rate || b.active >= p.PerIP {
		return false
	}
	b.attempts++
	b.active++
	g.active++
	return true
}

func (g *gateway) leave(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.peers[key].active--
	g.active--
}

func proxyLine(src, dst *net.TCPAddr) string {
	family := "TCP4"
	target := dst.IP
	if src.IP.To4() == nil {
		family = "TCP6"
		if target.To4() != nil {
			target = net.IPv6zero
		}
	}
	if family == "TCP4" && target.To4() == nil {
		target = net.IPv4zero
	}
	return fmt.Sprintf("PROXY %s %s %s %d %d\r\n", family, src.IP, target, src.Port, dst.Port)
}

func (g *gateway) accept(conn net.Conn) {
	p, ok := g.rule()
	peer, valid := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || !p.Enabled || !valid || !g.enter(peer.IP.String(), p) {
		g.denied.Add(1)
		conn.Close()
		return
	}
	go func() {
		defer g.leave(peer.IP.String())
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, body, raw, err := readPacket(conn)
		h, err2 := parseHandshake(body)
		if err != nil || err2 != nil {
			g.denied.Add(1)
			return
		}
		route, addr, found := g.resolveRoute(p, h.ServerAddress)
		if !found {
			g.denied.Add(1)
			return
		}
		if h.NextState == 1 {
			_, status, request, err := readPacket(conn)
			if err != nil || len(status) != 1 || status[0] != 0 {
				g.denied.Add(1)
				return
			}
			raw = append(raw, request...)
		}
		backend, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			route.offline(conn, h.NextState)
			return
		}
		defer backend.Close()
		backend.SetDeadline(time.Now().Add(5 * time.Second))
		if p.Proxy {
			if _, err = io.WriteString(backend, proxyLine(peer, conn.LocalAddr().(*net.TCPAddr))); err != nil {
				route.offline(conn, h.NextState)
				return
			}
		}
		if _, err = backend.Write(raw); err != nil {
			route.offline(conn, h.NextState)
			return
		}
		if h.NextState == 1 {
			route.status(conn, backend)
			return
		}
		g.online.Add(1)
		defer g.online.Add(-1)
		conn.SetDeadline(time.Time{})
		backend.SetDeadline(time.Time{})
		go func() { io.Copy(backend, conn); backend.Close() }()
		io.Copy(conn, backend)
	}()
}

func main() {
	host, addr, key, base := os.Getenv("SITE_DOMAIN"), os.Getenv("GAME_ORIGIN"), os.Getenv("GAME_CONTROL"), os.Getenv("WAF_API_BASE")
	listen := ":25565"
	targets := map[string]string{}
	if extra := os.Getenv("GAME_ORIGINS"); base != "" && extra != "" {
		if json.Unmarshal([]byte(extra), &targets) != nil {
			log.Fatal("Invalid game server list")
		}
	}
	if base == "" {
		exe, err := os.Executable()
		if err != nil {
			log.Fatal(err)
		}
		root := filepath.Dir(exe)
		var spec struct {
			Targets    map[string]string `json:"game_origins"`
			Site       string
			GameOrigin string `json:"game_origin"`
			GamePort   int    `json:"game_port"`
		}
		b, err := os.ReadFile(filepath.Join(root, ".installed.json"))
		if err != nil || json.Unmarshal(b, &spec) != nil || spec.GamePort < 1024 || spec.GamePort > 65535 {
			log.Fatal("Complete Windows setup with game_origin first.")
		}
		host, addr, listen, base, key = spec.Site, spec.GameOrigin, ":"+strconv.Itoa(spec.GamePort), "http://127.0.0.1:18080", ""
		targets = spec.Targets
		b, err = os.ReadFile(filepath.Join(root, "services.env"))
		if err != nil {
			log.Fatal("Missing services.env")
		}
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "GAME_CONTROL=") {
				key = strings.TrimSpace(strings.TrimPrefix(line, "GAME_CONTROL="))
			}
		}
	}
	if host == "" || addr == "" || key == "" || base == "" {
		log.Fatal("Missing game gateway configuration")
	}
	g := &gateway{domain: host, upstream: addr, targets: targets, peers: make(map[string]*bucket)}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		log.Fatal(err)
	}
	go g.poll(base, key)
	log.Print("Zonely Game WAF listening on ", listen)
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		g.accept(c)
	}
}

func buildStatusResponse(motd string, icon string) string {
	type statusResponse struct {
		Version struct {
			Name     string `json:"name"`
			Protocol int    `json:"protocol"`
		} `json:"version"`
		Players struct {
			Max    int `json:"max"`
			Online int `json:"online"`
		} `json:"players"`
		Description interface{} `json:"description"`
		Favicon     string      `json:"favicon,omitempty"`
	}

	var resp statusResponse
	resp.Version.Name = "Zonely WAF"
	resp.Version.Protocol = 0
	resp.Players.Max = 0
	resp.Players.Online = 0
	resp.Description = map[string]string{"text": motd}
	if icon != "" {
		resp.Favicon = icon
	}
	encoded, _ := json.Marshal(resp)
	return string(encoded)
}

type Handshake struct {
	ServerAddress string
	ServerPort    uint16
	NextState     int
}

func parseHandshake(data []byte) (*Handshake, error) {
	reader := bytes.NewReader(data)
	packetID, err := readVarInt(reader)
	if err != nil || packetID != 0x00 {
		return nil, errors.New("invalid handshake id")
	}
	_, err = readVarInt(reader)
	if err != nil {
		return nil, err
	}
	serverAddress, err := readString(reader)
	if err != nil {
		return nil, err
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(reader, portBytes[:]); err != nil {
		return nil, err
	}
	serverPort := uint16(portBytes[0])<<8 | uint16(portBytes[1])
	nextState, err := readVarInt(reader)
	if err != nil {
		return nil, err
	}
	if len(serverAddress) == 0 || len(serverAddress) > 255 || strings.ContainsRune(serverAddress, 0) || reader.Len() != 0 || (nextState != 1 && nextState != 2 && nextState != 3) {
		return nil, errors.New("invalid handshake")
	}
	return &Handshake{
		ServerAddress: serverAddress,
		ServerPort:    serverPort,
		NextState:     nextState,
	}, nil
}

func readPacket(conn net.Conn) (int, []byte, []byte, error) {
	return readBounded(conn, 1024)
}

func readBounded(conn net.Conn, maximum int) (int, []byte, []byte, error) {
	length, lenBytes, err := readVarIntBytes(conn)
	if err != nil {
		return 0, nil, nil, err
	}
	if length <= 0 || length > maximum {
		return length, nil, nil, errors.New("invalid frame length")
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(conn, data); err != nil {
		return length, nil, nil, err
	}
	raw := append([]byte{}, lenBytes...)
	raw = append(raw, data...)
	return length, data, raw, nil
}

func writePacket(conn net.Conn, packetID int, payload []byte) error {
	buf := bytes.Buffer{}
	buf.Write(writeVarInt(packetID))
	if len(payload) > 0 {
		buf.Write(payload)
	}
	packet := buf.Bytes()
	full := append(writeVarInt(len(packet)), packet...)
	_, err := conn.Write(full)
	return err
}

func readVarIntBytes(r io.Reader) (int, []byte, error) {
	var num int
	var shift uint
	var out []byte
	for i := 0; i < 5; i++ {
		var b [1]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, nil, err
		}
		out = append(out, b[0])
		num |= int(b[0]&0x7F) << shift
		if (b[0] & 0x80) == 0 {
			return num, out, nil
		}
		shift += 7
	}
	return 0, nil, errors.New("varint too long")
}

func readVarInt(r io.Reader) (int, error) {
	val, _, err := readVarIntBytes(r)
	return val, err
}

func writeVarInt(value int) []byte {
	var out []byte
	for {
		b := byte(value & 0x7F)
		value >>= 7
		if value != 0 {
			b |= 0x80
		}
		out = append(out, b)
		if value == 0 {
			break
		}
	}
	return out
}

func readString(r io.Reader) (string, error) {
	length, err := readVarInt(r)
	if err != nil {
		return "", err
	}
	if length <= 0 || length > 1024 {
		return "", nil
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

func writeString(value string) []byte {
	buf := []byte(value)
	out := append(writeVarInt(len(buf)), buf...)
	return out
}

func translateColorCodes(value string) string {
	if value == "" {
		return value
	}
	runes := []rune(value)
	var out []rune
	allowed := "0123456789abcdefklmnor"
	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		if ch == '&' && i+1 < len(runes) {
			next := unicodeLower(runes[i+1])
			if strings.ContainsRune(allowed, next) {
				out = append(out, rune(0xA7))
				out = append(out, next)
				i++
				continue
			}
		}
		out = append(out, ch)
	}
	return string(out)
}
func unicodeLower(r rune) rune {
	if r >= 'A' && r <= 'Z' {
		return r + 32
	}
	return r
}

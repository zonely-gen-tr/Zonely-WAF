package main

import (
	"bytes"
	"encoding/json"
	"net"
	"strings"
	"time"
)

type gameRoute struct {
	Subdomain string
	Target    string
	Line1     string `json:"motd_line1"`
	Line2     string `json:"motd_line2"`
	Icon      string `json:"motd_icon"`
	Offline   string `json:"offline_message"`
	Override  bool
}

func (g *gateway) resolveRoute(p policy, host string) (gameRoute, string, bool) {
	if len(p.Entries) == 0 && p.Revision == "" {
		p.Entries = []gameRoute{{Subdomain: p.Host, Target: "main", Line1: p.Motd}}
	}
	for _, r := range p.Entries {
		if !strings.EqualFold(strings.TrimSuffix(host, "."), r.Subdomain+"."+g.domain) {
			continue
		}
		if r.Target == "main" {
			return r, g.upstream, true
		}
		addr, ok := g.targets[r.Target]
		return r, addr, ok && addr != ""
	}
	return gameRoute{}, "", false
}

func (r gameRoute) text() string {
	msg := r.Line1
	if r.Line2 != "" {
		msg += "\n" + r.Line2
	}
	if strings.TrimSpace(msg) == "" {
		msg = "Server offline"
	}
	return translateColorCodes(msg)
}

func finishPing(conn net.Conn) {
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, ping, _, err := readPacket(conn)
	if err == nil && len(ping) == 9 && ping[0] == 1 {
		writePacket(conn, 1, ping[1:])
	}
}

func (r gameRoute) offline(conn net.Conn, mode int) {
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if mode == 1 {
		if writePacket(conn, 0, writeString(buildStatusResponse(r.text(), r.Icon))) == nil {
			finishPing(conn)
		}
		return
	}
	msg := r.Offline
	if strings.TrimSpace(msg) == "" {
		msg = "Server offline"
	}
	body, _ := json.Marshal(map[string]string{"text": translateColorCodes(msg)})
	writePacket(conn, 0, writeString(string(body)))
}

func (r gameRoute) status(client, backend net.Conn) {
	backend.SetReadDeadline(time.Now().Add(1900 * time.Millisecond))
	_, packet, raw, err := readBounded(backend, 131072)
	if err != nil || len(packet) < 3 || packet[0] != 0 {
		r.offline(client, 1)
		return
	}
	reader := bytes.NewReader(packet[1:])
	length, err := readVarInt(reader)
	if err != nil || length != reader.Len() {
		r.offline(client, 1)
		return
	}
	var info map[string]json.RawMessage
	if json.Unmarshal(packet[len(packet)-length:], &info) != nil || info == nil {
		r.offline(client, 1)
		return
	}
	if r.Override {
		info["description"], _ = json.Marshal(map[string]string{"text": r.text()})
		if r.Icon != "" {
			info["favicon"], _ = json.Marshal(r.Icon)
		}
		if data, err := json.Marshal(info); err == nil && len(data) <= 131068 && len([]rune(string(data))) <= 32767 {
			if writePacket(client, 0, writeString(string(data))) == nil {
				finishPing(client)
			}
			return
		}
	}
	if _, err := client.Write(raw); err == nil {
		finishPing(client)
	}
}

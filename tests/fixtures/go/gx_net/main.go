// gx_net: the network as Go does it (its own resolver call, non-blocking sockets on an I/O
// completion port, ConnectEx/WSARecv/WSASend). An HTTP GET with net/http, then a raw TCP
// connection that speaks a WebSocket-style upgrade and reads one frame. Hosts are reserved names.
package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	status, body := "none", ""
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Get("http://c2.example.invalid/status")
	if err != nil {
		status = "err:" + short(err)
	} else {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		status, body = fmt.Sprint(resp.StatusCode), string(b)
	}

	ws := "none"
	conn, err := net.DialTimeout("tcp", "ws.example.invalid:8080", 20*time.Second)
	if err != nil {
		ws = "err:" + short(err)
	} else {
		const key = "d2FpbmVtdS1maXh0dXJlIQ=="
		fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: ws.example.invalid:8080\r\nUpgrade: websocket\r\n"+
			"Connection: Upgrade\r\nSec-WebSocket-Key: "+key+"\r\nSec-WebSocket-Version: 13\r\n\r\n")
		conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		r := bufio.NewReader(conn)
		line, _ := r.ReadString('\n')
		ws = strings.TrimSpace(line)
		accept := ""
		for {
			l, err := r.ReadString('\n')
			if err != nil || l == "\r\n" {
				break
			}
			if k, v, ok := strings.Cut(l, ":"); ok && strings.EqualFold(k, "Sec-WebSocket-Accept") {
				accept = strings.TrimSpace(v)
			}
		}
		sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		if accept == base64.StdEncoding.EncodeToString(sum[:]) {
			ws += " accept=ok"
		} else {
			ws += " accept=bad"
		}
		// A client frame is masked (RFC 6455): text "hello", mask 1 2 3 4.
		mask := []byte{1, 2, 3, 4}
		frame := []byte{0x81, 0x80 | 5}
		frame = append(frame, mask...)
		for i, c := range []byte("hello") {
			frame = append(frame, c^mask[i%4])
		}
		conn.Write(frame)
		hdr := make([]byte, 2)
		if _, err := io.ReadFull(r, hdr); err == nil && hdr[0] == 0x81 {
			payload := make([]byte, hdr[1]&0x7f)
			io.ReadFull(r, payload)
			ws += " frame=" + string(payload)
		}
		conn.Close()
	}
	msg := fmt.Sprintf("gx-net: http=%s body=%s ws=%s", status, body, ws)
	os.WriteFile(`C:\result_gonet.txt`, []byte(msg), 0o644)
	fmt.Println(msg)
}

func short(err error) string {
	s := err.Error()
	if len(s) > 60 {
		s = s[len(s)-60:]
	}
	return s
}

// gx_net: the network as Go does it (its own resolver call, non-blocking sockets on an I/O
// completion port, ConnectEx/WSARecv/WSASend). An HTTP GET with net/http, then a raw TCP
// connection that speaks a WebSocket-style upgrade and reads one frame. Hosts are reserved names.
package main

import (
	"bufio"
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
		fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: ws.example.invalid:8080\r\nUpgrade: websocket\r\n"+
			"Connection: Upgrade\r\nSec-WebSocket-Key: d2FpbmVtdS1maXh0dXJlIQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
		conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		r := bufio.NewReader(conn)
		line, _ := r.ReadString('\n')
		ws = strings.TrimSpace(line)
		for {
			l, err := r.ReadString('\n')
			if err != nil || l == "\r\n" {
				break
			}
		}
		hdr := make([]byte, 2)
		if _, err := io.ReadFull(r, hdr); err == nil && hdr[0] == 0x81 {
			payload := make([]byte, hdr[1]&0x7f)
			io.ReadFull(r, payload)
			ws += " frame=" + string(payload)
			conn.Write([]byte{0x81, 0x05, 'h', 'e', 'l', 'l', 'o'})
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

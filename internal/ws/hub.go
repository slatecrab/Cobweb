package ws

import (
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	TopicEvents     = "events"
	TopicAlerts     = "alerts"
	TopicIPProfiles = "ip-profiles"
)

type Message struct {
	Topic     string    `json:"topic"`
	Timestamp time.Time `json:"timestamp"`
	Data      any       `json:"data"`
}

type client struct {
	topic string
	conn  *websocket.Conn
	send  chan []byte
}

type Hub struct {
	mu      sync.RWMutex
	clients map[string]map[*client]struct{}
	upgr    websocket.Upgrader
}

func NewHub() *Hub {
	return &Hub{
		clients: map[string]map[*client]struct{}{
			TopicEvents:     {},
			TopicAlerts:     {},
			TopicIPProfiles: {},
		},
		upgr: websocket.Upgrader{
			ReadBufferSize:  1024,
			WriteBufferSize: 4096,
			CheckOrigin:     checkSameOrigin,
		},
	}
}

// checkSameOrigin prevents Cross-Site WebSocket Hijacking (CSWSH) when Web UI listens on 0.0.0.0.
func checkSameOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	origHost := u.Hostname()
	reqHost := r.Host
	if h, _, splitErr := net.SplitHostPort(r.Host); splitErr == nil {
		reqHost = h
	}
	return origHost != "" && strings.EqualFold(origHost, reqHost)
}

func (h *Hub) Broadcast(topic string, payload any) {
	h.mu.RLock()
	topicClients := h.clients[topic]
	if len(topicClients) == 0 {
		h.mu.RUnlock()
		return
	}
	raw, err := json.Marshal(Message{
		Topic:     topic,
		Timestamp: time.Now().UTC(),
		Data:      payload,
	})
	if err != nil {
		h.mu.RUnlock()
		return
	}
	for c := range topicClients {
		// Non-blocking send: slow WebSocket clients never stall honeypot or alert pipelines
		select {
		case c.send <- raw:
		default:
		}
	}
	h.mu.RUnlock()
}

func (h *Hub) ServeWS(topic string, w http.ResponseWriter, r *http.Request) {
	conn, err := h.upgr.Upgrade(w, r, nil)
	if err != nil {
		slog.Debug("websocket upgrade failed", "topic", topic, "error", err)
		return
	}
	c := &client{
		topic: topic,
		conn:  conn,
		send:  make(chan []byte, 128),
	}
	h.mu.Lock()
	if _, ok := h.clients[topic]; !ok {
		h.clients[topic] = make(map[*client]struct{})
	}
	h.clients[topic][c] = struct{}{}
	h.mu.Unlock()

	go h.writePump(c)
	go h.readPump(c)
}

func (h *Hub) removeClient(c *client) {
	h.mu.Lock()
	if m, ok := h.clients[c.topic]; ok {
		if _, exists := m[c]; exists {
			delete(m, c)
			close(c.send)
		}
	}
	h.mu.Unlock()
	_ = c.conn.Close()
}

func (h *Hub) readPump(c *client) {
	defer h.removeClient(c)
	c.conn.SetReadLimit(2048)
	_ = c.conn.SetReadDeadline(time.Now().Add(90 * time.Second))
	c.conn.SetPongHandler(func(string) error {
		_ = c.conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		return nil
	})
	for {
		if _, _, err := c.conn.ReadMessage(); err != nil {
			return
		}
	}
}

func (h *Hub) writePump(c *client) {
	ticker := time.NewTicker(30 * time.Second)
	defer func() {
		ticker.Stop()
		_ = c.conn.Close()
	}()
	for {
		select {
		case msg, ok := <-c.send:
			_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if !ok {
				_ = c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		case <-ticker.C:
			_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

func (h *Hub) CloseAll() {
	h.mu.Lock()
	var all []*client
	for _, m := range h.clients {
		for c := range m {
			all = append(all, c)
		}
	}
	h.mu.Unlock()
	for _, c := range all {
		h.removeClient(c)
	}
}

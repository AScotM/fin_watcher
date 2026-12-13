// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	DefaultTCPFile          = "/proc/net/tcp"
	DefaultTCP6File         = "/proc/net/tcp6"
	DefaultWatchInterval    = 2 * time.Second
	DefaultResolveTimeout   = 200 * time.Millisecond
	DefaultMaxProcessAge    = 5 * time.Second
	DefaultMaxConcurrentDNS = 10
	MinFieldCount           = 10
	MaxConcurrentDNSLimit   = 1000
	MaxResolveTimeout       = 30 * time.Second
	MinWatchInterval        = 100 * time.Millisecond
	DNSCacheTTL             = 5 * time.Minute
)

var warnLog = log.New(os.Stderr, "WARNING: ", log.LstdFlags)

var tcpStates = map[int]string{
	1:  "ESTABLISHED",
	2:  "SYN_SENT",
	3:  "SYN_RECV",
	4:  "FIN_WAIT1",
	5:  "FIN_WAIT2",
	6:  "TIME_WAIT",
	7:  "CLOSE",
	8:  "CLOSE_WAIT",
	9:  "LAST_ACK",
	10: "LISTEN",
	11: "CLOSING",
	12: "NEW_SYN_RECV",
}

var finStates = map[string]bool{
	"FIN_WAIT1":  true,
	"FIN_WAIT2":  true,
	"TIME_WAIT":  true,
	"CLOSE_WAIT": true,
	"LAST_ACK":   true,
	"CLOSING":    true,
}

var stateColors = map[string]string{
	"ESTABLISHED":  "\033[32m%s\033[0m",
	"LISTEN":       "\033[34m%s\033[0m",
	"CLOSE":        "\033[31m%s\033[0m",
	"TIME_WAIT":    "\033[33m%s\033[0m",
	"SYN_SENT":     "\033[36m%s\033[0m",
	"SYN_RECV":     "\033[36m%s\033[0m",
	"FIN_WAIT1":    "\033[35m%s\033[0m",
	"FIN_WAIT2":    "\033[35m%s\033[0m",
	"CLOSE_WAIT":   "\033[31m%s\033[0m",
	"LAST_ACK":     "\033[31m%s\033[0m",
	"CLOSING":      "\033[31m%s\033[0m",
	"NEW_SYN_RECV": "\033[36m%s\033[0m",
	"UNKNOWN":      "\033[90m%s\033[0m",
}

type ConnectionError struct {
	Op   string
	Path string
	Err  error
}

func (e *ConnectionError) Error() string {
	if e.Path != "" {
		return fmt.Sprintf("%s %s: %v", e.Op, e.Path, e.Err)
	}
	return fmt.Sprintf("%s: %v", e.Op, e.Err)
}

func (e *ConnectionError) Unwrap() error {
	return e.Err
}

type ParseError struct {
	Field string
	Value string
	Err   error
}

func (e *ParseError) Error() string {
	return fmt.Sprintf("parse error for %s '%s': %v", e.Field, e.Value, e.Err)
}

func (e *ParseError) Unwrap() error {
	return e.Err
}

type ConfigError struct {
	Field string
	Value interface{}
	Err   error
}

func (e *ConfigError) Error() string {
	return fmt.Sprintf("config error for %s '%v': %v", e.Field, e.Value, e.Err)
}

func (e *ConfigError) Unwrap() error {
	return e.Err
}

type DNSError struct {
	IP  string
	Err error
}

func (e *DNSError) Error() string {
	return fmt.Sprintf("DNS resolution failed for %s: %v", e.IP, e.Err)
}

func (e *DNSError) Unwrap() error {
	return e.Err
}

type Socket struct {
	LocalIP      string `json:"local_ip"`
	LocalPort    int    `json:"local_port"`
	RemoteIP     string `json:"remote_ip"`
	RemotePort   int    `json:"remote_port"`
	State        string `json:"state"`
	Process      string `json:"process"`
	Resolved     string `json:"resolved,omitempty"`
	FirstSeen    string `json:"first_seen,omitempty"`
	Duration     string `json:"duration,omitempty"`
	TXQueue      int    `json:"tx_queue,omitempty"`
	RXQueue      int    `json:"rx_queue,omitempty"`
	UID          int    `json:"uid,omitempty"`
	Inode        string `json:"inode,omitempty"`
	StateChanges int    `json:"state_changes,omitempty"`
}

type ConnectionHistory struct {
	State     string    `json:"state"`
	Timestamp time.Time `json:"timestamp"`
	Duration  string    `json:"duration,omitempty"`
	TXQueue   int       `json:"tx_queue,omitempty"`
	RXQueue   int       `json:"rx_queue,omitempty"`
}

type FinConnection struct {
	Socket        Socket              `json:"socket"`
	FirstSeen     time.Time           `json:"first_seen"`
	LastState     string              `json:"last_state"`
	StateHistory  []ConnectionHistory `json:"state_history"`
	TotalDuration string              `json:"total_duration"`
	IsListening   bool                `json:"is_listening"`
	IsEstablished bool                `json:"is_established"`
	CloseReason   string              `json:"close_reason,omitempty"`
}

type ConnectionStats struct {
	Total                int            `json:"total"`
	ByState              map[string]int `json:"by_state"`
	ByProcess            map[string]int `json:"by_process"`
	Timestamp            time.Time      `json:"timestamp"`
	IPv4Count            int            `json:"ipv4_count"`
	IPv6Count            int            `json:"ipv6_count"`
	FinConnections       int            `json:"fin_connections"`
	EstablishedCount     int            `json:"established_count"`
	ListeningCount       int            `json:"listening_count"`
	StateTransitions     int            `json:"state_transitions"`
	ActiveFinConnections int            `json:"active_fin_connections"`
}

type FinTracker struct {
	mu           sync.RWMutex
	connections  map[string]*FinConnection
	stateHistory map[string][]ConnectionHistory
}

// Inode distinguishes concurrent sockets with identical endpoints when available.
func socketKey(s Socket) string {
	return net.JoinHostPort(s.LocalIP, strconv.Itoa(s.LocalPort)) + "/" + net.JoinHostPort(s.RemoteIP, strconv.Itoa(s.RemotePort)) + "/" + s.Inode
}

// Reconcile only after a complete collection, never after a failed read.
func (ft *FinTracker) Reconcile(sockets []Socket) {
	seen := make(map[string]bool, len(sockets))
	for _, s := range sockets {
		seen[socketKey(s)] = true
	}
	ft.mu.Lock()
	defer ft.mu.Unlock()
	for k := range ft.connections {
		if !seen[k] {
			delete(ft.connections, k)
		}
	}
}

func NewFinTracker() *FinTracker {
	return &FinTracker{
		connections:  make(map[string]*FinConnection),
		stateHistory: make(map[string][]ConnectionHistory),
	}
}

func (ft *FinTracker) Track(socket Socket, txQueue, rxQueue int) {
	key := socketKey(socket)

	ft.mu.Lock()
	defer ft.mu.Unlock()

	now := time.Now()

	if finConn, exists := ft.connections[key]; exists {
		if finConn.Socket.State != socket.State {
			finConn.StateHistory = append(finConn.StateHistory, ConnectionHistory{
				State:     socket.State,
				Timestamp: now,
				Duration:  formatDuration(now.Sub(finConn.LastStateChange())),
				TXQueue:   txQueue,
				RXQueue:   rxQueue,
			})
			if len(finConn.StateHistory) > 128 {
				finConn.StateHistory = append([]ConnectionHistory(nil), finConn.StateHistory[len(finConn.StateHistory)-128:]...)
			}
			finConn.LastState = socket.State
			finConn.Socket.StateChanges++
		}

		changes := finConn.Socket.StateChanges
		finConn.Socket = socket
		finConn.Socket.StateChanges = changes
		finConn.Socket.TXQueue = txQueue
		finConn.Socket.RXQueue = rxQueue
		finConn.TotalDuration = formatDuration(now.Sub(finConn.FirstSeen))

		finConn.IsListening = socket.State == "LISTEN"
		finConn.IsEstablished = socket.State == "ESTABLISHED"

		if finStates[socket.State] {
			ft.determineCloseReason(finConn, socket.State)
		}
	} else {
		finConn := &FinConnection{
			Socket:    socket,
			FirstSeen: now,
			LastState: socket.State,
			StateHistory: []ConnectionHistory{{
				State:     socket.State,
				Timestamp: now,
				TXQueue:   txQueue,
				RXQueue:   rxQueue,
			}},
			IsListening:   socket.State == "LISTEN",
			IsEstablished: socket.State == "ESTABLISHED",
		}
		finConn.Socket.TXQueue = txQueue
		finConn.Socket.RXQueue = rxQueue
		finConn.Socket.StateChanges = 0
		ft.determineCloseReason(finConn, socket.State)

		ft.connections[key] = finConn
	}
}

func (ft *FinTracker) determineCloseReason(finConn *FinConnection, currentState string) {
	switch currentState {
	case "FIN_WAIT1":
		finConn.CloseReason = "Local endpoint initiated close (sent FIN)"
	case "FIN_WAIT2":
		finConn.CloseReason = "Remote endpoint acknowledged FIN, waiting for remote FIN"
	case "TIME_WAIT":
		finConn.CloseReason = "Both ends closed, waiting for lingering packets"
	case "CLOSE_WAIT":
		finConn.CloseReason = "Remote endpoint initiated close, waiting for local close"
	case "LAST_ACK":
		finConn.CloseReason = "Local endpoint sent FIN, waiting for final ACK"
	case "CLOSING":
		finConn.CloseReason = "Both endpoints initiated close simultaneously"
	}
}

func (ft *FinTracker) GetFinConnection(socket Socket) (*FinConnection, bool) {
	key := socketKey(socket)

	ft.mu.RLock()
	defer ft.mu.RUnlock()

	if finConn, exists := ft.connections[key]; exists {
		copy := *finConn
		copy.StateHistory = append([]ConnectionHistory(nil), finConn.StateHistory...)
		return &copy, true
	}
	return nil, false
}

func (ft *FinTracker) GetDuration(socket Socket) (time.Duration, bool) {
	key := socketKey(socket)

	ft.mu.RLock()
	defer ft.mu.RUnlock()

	if finConn, exists := ft.connections[key]; exists {
		return time.Since(finConn.FirstSeen), true
	}
	return 0, false
}

func (ft *FinTracker) GetAllFinConnections() []*FinConnection {
	ft.mu.RLock()
	defer ft.mu.RUnlock()

	connections := make([]*FinConnection, 0, len(ft.connections))
	for _, conn := range ft.connections {
		copy := *conn
		copy.StateHistory = append([]ConnectionHistory(nil), conn.StateHistory...)
		connections = append(connections, &copy)
	}
	return connections
}

func (ft *FinTracker) GetStateHistory(key string) []ConnectionHistory {
	ft.mu.RLock()
	defer ft.mu.RUnlock()

	return ft.stateHistory[key]
}

func (fc *FinConnection) LastStateChange() time.Time {
	if len(fc.StateHistory) == 0 {
		return fc.FirstSeen
	}
	return fc.StateHistory[len(fc.StateHistory)-1].Timestamp
}

func (ft *FinTracker) Cleanup() {
	ft.mu.Lock()
	defer ft.mu.Unlock()

	// Active sockets are retained until reconciliation.

}

type DNSResolver struct {
	cache     map[string]string
	cacheTime map[string]time.Time
	mu        sync.RWMutex
	ttl       time.Duration
}

func NewDNSResolver(ttl time.Duration) *DNSResolver {
	return &DNSResolver{
		cache:     make(map[string]string),
		cacheTime: make(map[string]time.Time),
		ttl:       ttl,
	}
}

func (dr *DNSResolver) Lookup(ip string, timeout time.Duration, resolver *net.Resolver) string {
	dr.mu.RLock()
	cached, exists := dr.cache[ip]
	cacheTime, timeExists := dr.cacheTime[ip]
	dr.mu.RUnlock()

	if exists && timeExists && time.Since(cacheTime) <= dr.ttl {
		return cached
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	names, err := resolver.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}

	result := strings.TrimRight(names[0], ".")

	dr.mu.Lock()
	dr.cache[ip] = result
	dr.cacheTime[ip] = time.Now()
	dr.mu.Unlock()

	return result
}

func (dr *DNSResolver) Cleanup() {
	dr.mu.Lock()
	defer dr.mu.Unlock()

	cutoff := time.Now().Add(-dr.ttl)
	for ip, cacheTime := range dr.cacheTime {
		if cacheTime.Before(cutoff) {
			delete(dr.cache, ip)
			delete(dr.cacheTime, ip)
		}
	}
}

type Config struct {
	TCPFile          string        `json:"tcp_file"`
	TCP6File         string        `json:"tcp6_file"`
	WatchInterval    time.Duration `json:"watch_interval"`
	State            string        `json:"state"`
	LocalIP          string        `json:"local_ip"`
	RemoteIP         string        `json:"remote_ip"`
	Port             int           `json:"port"`
	Process          string        `json:"process"`
	SortBy           string        `json:"sort"`
	Format           string        `json:"format"`
	NoColor          bool          `json:"no_color"`
	Verbose          bool          `json:"verbose"`
	ShowStats        bool          `json:"show_stats"`
	Resolve          bool          `json:"resolve"`
	ResolveTimeout   time.Duration `json:"resolve_timeout"`
	Summary          bool          `json:"summary"`
	MaxProcessAge    time.Duration `json:"max_process_age"`
	MaxConcurrentDNS int           `json:"max_concurrent_dns"`
	WatchFin         bool          `json:"watch_fin"`
	ShowDurations    bool          `json:"show_durations"`
	ShowFinDetails   bool          `json:"show_fin_details"`
	ShowQueueInfo    bool          `json:"show_queue_info"`
	ShowStateHistory bool          `json:"show_state_history"`
}

type ProcessManager struct {
	mu         sync.RWMutex
	cache      map[string]string
	lastUpdate time.Time
	updating   bool
}

func NewProcessManager() *ProcessManager {
	return &ProcessManager{
		cache: make(map[string]string),
	}
}

func (pm *ProcessManager) Get(refreshInterval time.Duration) map[string]string {
	pm.mu.RLock()
	cacheValid := pm.cache != nil && time.Since(pm.lastUpdate) <= refreshInterval && !pm.updating
	if cacheValid {
		defer pm.mu.RUnlock()
		return pm.cache
	}
	pm.mu.RUnlock()

	pm.mu.Lock()
	defer pm.mu.Unlock()

	if pm.cache != nil && time.Since(pm.lastUpdate) <= refreshInterval && !pm.updating {
		return pm.cache
	}

	pm.updating = true
	pm.cache = pm.buildProcessMap()
	pm.lastUpdate = time.Now()
	pm.updating = false
	return pm.cache
}

func (pm *ProcessManager) buildProcessMap() map[string]string {
	processMap := make(map[string]string)
	procs, err := os.ReadDir("/proc")
	if err != nil {
		warnLog.Printf("Failed to read /proc: %v", err)
		return processMap
	}

	for _, proc := range procs {
		if !proc.IsDir() {
			continue
		}

		pid := proc.Name()
		if !isPid(pid) {
			continue
		}

		inodes := pm.getSocketInodes(pid)
		processName := pm.getProcessName(pid)

		if processName != "" {
			for inode := range inodes {
				processMap[inode] = fmt.Sprintf("%s (%s)", processName, pid)
			}
		}
	}
	return processMap
}

func (pm *ProcessManager) getSocketInodes(pid string) map[string]bool {
	inodes := make(map[string]bool)
	fdPath := fmt.Sprintf("/proc/%s/fd", pid)

	fds, err := os.ReadDir(fdPath)
	if err != nil {
		return inodes
	}

	for _, fd := range fds {
		fdFullPath := filepath.Join(fdPath, fd.Name())
		target, err := os.Readlink(fdFullPath)
		if err != nil || !strings.HasPrefix(target, "socket:[") {
			continue
		}
		inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
		inodes[inode] = true
	}
	return inodes
}

func (pm *ProcessManager) getProcessName(pid string) string {
	commPath := fmt.Sprintf("/proc/%s/comm", pid)
	if commData, err := os.ReadFile(commPath); err == nil {
		return strings.TrimSpace(string(commData))
	}

	cmdlinePath := fmt.Sprintf("/proc/%s/cmdline", pid)
	if cmdlineData, err := os.ReadFile(cmdlinePath); err == nil {
		cmdline := strings.TrimSpace(string(cmdlineData))
		if strings.Contains(cmdline, "\x00") {
			cmdline = strings.Split(cmdline, "\x00")[0]
		}
		return filepath.Base(cmdline)
	}

	return ""
}

func isPid(name string) bool {
	for _, char := range name {
		if char < '0' || char > '9' {
			return false
		}
	}
	return name != ""
}

func safePath(path string) bool {
	cleaned := filepath.Clean(path)
	return strings.HasPrefix(cleaned, "/proc/net/") && !strings.Contains(cleaned, "..")
}

func parseHexIPPort(s string, isIPv6 bool) (string, int, error) {
	parts := strings.Split(s, ":")
	if isIPv6 {
		if len(parts) < 2 {
			return "", 0, &ParseError{Field: "ip:port", Value: s, Err: errors.New("invalid IPv6 format")}
		}
		ipHex := strings.Join(parts[:len(parts)-1], "")
		portHex := parts[len(parts)-1]
		parts = []string{ipHex, portHex}
	} else {
		if len(parts) != 2 {
			return "", 0, &ParseError{Field: "ip:port", Value: s, Err: errors.New("invalid IPv4 format")}
		}
	}

	ipHex, portHex := parts[0], parts[1]

	ipBytes, err := hex.DecodeString(ipHex)
	if err != nil {
		return "", 0, &ParseError{Field: "IP", Value: ipHex, Err: err}
	}

	if len(ipBytes)%4 == 0 {
		for i := 0; i < len(ipBytes); i += 4 {
			binary.BigEndian.PutUint32(ipBytes[i:i+4], binary.NativeEndian.Uint32(ipBytes[i:i+4]))
		}
	}

	expectedLen := 4
	if isIPv6 {
		expectedLen = 16
	}
	if len(ipBytes) != expectedLen {
		return "", 0, &ParseError{
			Field: "IP",
			Value: ipHex,
			Err:   fmt.Errorf("invalid IP length: got %d expected %d", len(ipBytes), expectedLen),
		}
	}

	ip := net.IP(ipBytes).String()
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return "", 0, &ParseError{Field: "port", Value: portHex, Err: err}
	}
	return ip, int(port), nil
}

// Linux exposes both queue counters in a single hexadecimal field.
func parseQueues(value string) (int, int, error) {
	tx, rx, ok := strings.Cut(value, ":")
	if !ok {
		return 0, 0, fmt.Errorf("invalid queue field %q", value)
	}
	a, e := strconv.ParseUint(tx, 16, 32)
	if e != nil {
		return 0, 0, e
	}
	b, e := strconv.ParseUint(rx, 16, 32)
	return int(a), int(b), e
}

func readTCPConnections(filePath string, verbose bool, isIPv6 bool, procMap map[string]string) ([]Socket, error) {
	if !safePath(filePath) {
		return nil, &ConnectionError{Op: "open", Path: filePath, Err: errors.New("invalid path")}
	}

	file, err := os.Open(filePath)
	if err != nil {
		if os.IsNotExist(err) && isIPv6 {
			return nil, nil
		}
		return nil, &ConnectionError{Op: "open", Path: filePath, Err: err}
	}
	defer file.Close()

	var sockets []Socket
	scanner := bufio.NewScanner(file)

	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("empty TCP table: %s", filePath)
	}

	lineNum := 1
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) < MinFieldCount {
			if verbose {
				warnLog.Printf("Skipping malformed line %d in %s: %s", lineNum, filePath, line)
			}
			continue
		}

		localIP, localPort, err := parseHexIPPort(fields[1], isIPv6)
		if err != nil {
			if verbose {
				warnLog.Printf("Line %d: local parse error: %v", lineNum, err)
			}
			continue
		}

		remoteIP, remotePort, err := parseHexIPPort(fields[2], isIPv6)
		if err != nil {
			if verbose {
				warnLog.Printf("Line %d: remote parse error: %v", lineNum, err)
			}
			continue
		}

		stateCode, err := strconv.ParseInt(fields[3], 16, 32)
		if err != nil {
			if verbose {
				warnLog.Printf("Line %d: state parse error: %v", lineNum, err)
			}
			continue
		}

		txQueue, rxQueue, err := parseQueues(fields[4])
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", filePath, lineNum, err)
		}
		uid, _ := strconv.ParseInt(fields[7], 10, 32)

		state := tcpStates[int(stateCode)]
		if state == "" {
			state = fmt.Sprintf("UNKNOWN(%d)", stateCode)
		}

		inode := fields[9]
		process := procMap[inode]
		if process == "" {
			process = "Unknown"
		}

		sockets = append(sockets, Socket{
			LocalIP:    localIP,
			LocalPort:  localPort,
			RemoteIP:   remoteIP,
			RemotePort: remotePort,
			State:      state,
			Process:    process,
			TXQueue:    int(txQueue),
			RXQueue:    int(rxQueue),
			UID:        int(uid),
			Inode:      inode,
		})
	}

	if err := scanner.Err(); err != nil {
		return sockets, &ConnectionError{Op: "read", Path: filePath, Err: err}
	}

	return sockets, nil
}

func readAllConnections(tcpFile, tcp6File string, verbose bool, maxProcessAge time.Duration, procManager *ProcessManager) ([]Socket, []string) {
	var sockets []Socket
	var errors []string
	var mu sync.Mutex
	var wg sync.WaitGroup

	procMap := procManager.Get(maxProcessAge)

	for _, filePath := range []string{tcpFile, tcp6File} {
		wg.Add(1)
		go func(path string, isIPv6 bool) {
			defer wg.Done()
			connections, err := readTCPConnections(path, verbose, isIPv6, procMap)
			if err != nil {
				mu.Lock()
				errors = append(errors, err.Error())
				mu.Unlock()
				return
			}
			mu.Lock()
			sockets = append(sockets, connections...)
			mu.Unlock()
		}(filePath, filePath == tcp6File)
	}
	wg.Wait()
	return sockets, errors
}

func validateFilters(state, localIP, remoteIP string) error {
	if state != "" {
		valid := false
		for _, validState := range tcpStates {
			if strings.EqualFold(state, validState) {
				valid = true
				break
			}
		}
		if !valid {
			return &ConfigError{Field: "state", Value: state, Err: errors.New("invalid state filter")}
		}
	}

	if localIP != "" {
		if _, _, err := net.ParseCIDR(localIP); err != nil {
			if net.ParseIP(localIP) == nil {
				return &ConfigError{Field: "local_ip", Value: localIP, Err: errors.New("invalid local IP filter")}
			}
		}
	}

	if remoteIP != "" {
		if _, _, err := net.ParseCIDR(remoteIP); err != nil {
			if net.ParseIP(remoteIP) == nil {
				return &ConfigError{Field: "remote_ip", Value: remoteIP, Err: errors.New("invalid remote IP filter")}
			}
		}
	}

	return nil
}

func validateConfig(cfg *Config) error {
	if cfg.Port < 0 || cfg.Port > 65535 {
		return fmt.Errorf("port must be 0..65535")
	}
	if cfg.WatchInterval < 0 {
		return &ConfigError{Field: "watch_interval", Value: cfg.WatchInterval, Err: errors.New("cannot be negative")}
	}

	if cfg.MaxProcessAge <= 0 {
		return &ConfigError{Field: "max_process_age", Value: cfg.MaxProcessAge, Err: errors.New("must be positive")}
	}

	if cfg.ResolveTimeout < 0 {
		return &ConfigError{Field: "resolve_timeout", Value: cfg.ResolveTimeout, Err: errors.New("cannot be negative")}
	}

	if cfg.ResolveTimeout > MaxResolveTimeout {
		return &ConfigError{Field: "resolve_timeout", Value: cfg.ResolveTimeout, Err: fmt.Errorf("too long, max %v", MaxResolveTimeout)}
	}

	if cfg.MaxConcurrentDNS <= 0 {
		return &ConfigError{Field: "max_concurrent_dns", Value: cfg.MaxConcurrentDNS, Err: errors.New("must be positive")}
	}

	if cfg.MaxConcurrentDNS > MaxConcurrentDNSLimit {
		return &ConfigError{Field: "max_concurrent_dns", Value: cfg.MaxConcurrentDNS, Err: fmt.Errorf("too high, max %d", MaxConcurrentDNSLimit)}
	}

	validSort := map[string]bool{"state": true, "local_ip": true, "remote_ip": true, "port": true, "process": true, "duration": true}
	if !validSort[cfg.SortBy] {
		return &ConfigError{
			Field: "sort",
			Value: cfg.SortBy,
			Err:   errors.New("must be one of: state, local_ip, remote_ip, port, process, duration"),
		}
	}

	validFormats := map[string]bool{"table": true, "json": true}
	if !validFormats[cfg.Format] {
		return &ConfigError{
			Field: "format",
			Value: cfg.Format,
			Err:   errors.New("must be one of: table, json"),
		}
	}

	if !safePath(cfg.TCPFile) || !safePath(cfg.TCP6File) {
		return &ConfigError{Field: "tcp_files", Value: cfg.TCPFile, Err: errors.New("invalid TCP file path")}
	}

	return validateFilters(cfg.State, cfg.LocalIP, cfg.RemoteIP)
}

func hostPrefix(ip string) string {
	if strings.Contains(ip, ":") {
		return "/128"
	}
	return "/32"
}

func filterSockets(sockets []Socket, state, localIP, remoteIP, process string, port int, watchFin bool) ([]Socket, error) {
	if state == "" && localIP == "" && remoteIP == "" && port == 0 && process == "" && !watchFin {
		return sockets, nil
	}

	var localNet, remoteNet *net.IPNet
	var err error

	if localIP != "" {
		if _, localNet, err = net.ParseCIDR(localIP); err != nil {
			_, localNet, err = net.ParseCIDR(localIP + hostPrefix(localIP))
			if err != nil {
				return nil, &ConfigError{Field: "local_ip", Value: localIP, Err: err}
			}
		}
	}

	if remoteIP != "" {
		if _, remoteNet, err = net.ParseCIDR(remoteIP); err != nil {
			_, remoteNet, err = net.ParseCIDR(remoteIP + hostPrefix(remoteIP))
			if err != nil {
				return nil, &ConfigError{Field: "remote_ip", Value: remoteIP, Err: err}
			}
		}
	}

	var filtered []Socket
	for _, s := range sockets {
		if state != "" && s.State != strings.ToUpper(state) {
			continue
		}
		if localNet != nil && !localNet.Contains(net.ParseIP(s.LocalIP)) {
			continue
		}
		if remoteNet != nil && !remoteNet.Contains(net.ParseIP(s.RemoteIP)) {
			continue
		}
		if port != 0 && s.LocalPort != port && s.RemotePort != port {
			continue
		}
		if process != "" && !strings.Contains(strings.ToLower(s.Process), strings.ToLower(process)) {
			continue
		}
		if watchFin && !finStates[s.State] {
			continue
		}
		filtered = append(filtered, s)
	}
	return filtered, nil
}

func sortSockets(sockets []Socket, sortBy string, finTracker *FinTracker) []Socket {
	sort.Slice(sockets, func(i, j int) bool {
		switch sortBy {
		case "state":
			return sockets[i].State < sockets[j].State
		case "local_ip":
			return sockets[i].LocalIP < sockets[j].LocalIP
		case "remote_ip":
			return sockets[i].RemoteIP < sockets[j].RemoteIP
		case "port":
			if sockets[i].LocalPort == sockets[j].LocalPort {
				return sockets[i].RemotePort < sockets[j].RemotePort
			}
			return sockets[i].LocalPort < sockets[j].LocalPort
		case "process":
			return sockets[i].Process < sockets[j].Process
		case "duration":
			durI, _ := finTracker.GetDuration(sockets[i])
			durJ, _ := finTracker.GetDuration(sockets[j])
			return durI > durJ
		default:
			return false
		}
	})
	return sockets
}

func calculateStats(sockets []Socket, finTracker *FinTracker) ConnectionStats {
	stats := ConnectionStats{
		ByState:   make(map[string]int),
		ByProcess: make(map[string]int),
		Timestamp: time.Now(),
		Total:     len(sockets),
	}

	finConnections := finTracker.GetAllFinConnections()
	stats.ActiveFinConnections = 0

	for _, socket := range sockets {
		stats.ByState[socket.State]++
		stats.ByProcess[socket.Process]++

		if finStates[socket.State] {
			stats.FinConnections++
		}

		if socket.State == "ESTABLISHED" {
			stats.EstablishedCount++
		}

		if socket.State == "LISTEN" {
			stats.ListeningCount++
		}

		if strings.Contains(socket.LocalIP, ":") {
			stats.IPv6Count++
		} else {
			stats.IPv4Count++
		}
	}

	for _, finConn := range finConnections {
		if finStates[finConn.Socket.State] {
			stats.ActiveFinConnections++
		}
		stats.StateTransitions += finConn.Socket.StateChanges
	}

	return stats
}

func resolveHosts(sockets []Socket, timeout time.Duration, maxConcurrent int, dnsResolver *DNSResolver) {
	if maxConcurrent <= 0 {
		maxConcurrent = DefaultMaxConcurrentDNS
	}
	if len(sockets) == 0 {
		return
	}

	if maxConcurrent > len(sockets) {
		maxConcurrent = len(sockets)
	}

	sem := make(chan struct{}, maxConcurrent)
	var wg sync.WaitGroup
	resolver := &net.Resolver{}

	for i := range sockets {
		wg.Add(1)
		go func(idx int) {
			sem <- struct{}{}
			defer func() {
				<-sem
				wg.Done()
			}()

			ip := sockets[idx].RemoteIP
			if ip == "0.0.0.0" || ip == "::" || ip == "*" {
				return
			}

			resolved := dnsResolver.Lookup(ip, timeout, resolver)
			if resolved != "" {
				sockets[idx].Resolved = resolved
			}
		}(i)
	}
	wg.Wait()
}

func displayFinConnectionDetails(finConn *FinConnection, noColor bool) {
	fmt.Printf("\nFIN Connection Details:\n")
	fmt.Printf("   Local:  %s:%d\n", finConn.Socket.LocalIP, finConn.Socket.LocalPort)
	fmt.Printf("   Remote: %s:%d\n", finConn.Socket.RemoteIP, finConn.Socket.RemotePort)
	fmt.Printf("   Process: %s\n", finConn.Socket.Process)
	fmt.Printf("   Current State: %s\n", finConn.Socket.State)
	fmt.Printf("   First Seen: %s\n", finConn.FirstSeen.Format("2006-01-02 15:04:05"))
	fmt.Printf("   Total Duration: %s\n", finConn.TotalDuration)
	fmt.Printf("   State Changes: %d\n", finConn.Socket.StateChanges)

	if finConn.CloseReason != "" {
		fmt.Printf("   Close Reason: %s\n", finConn.CloseReason)
	}

	fmt.Printf("   Queue Info: TX=%d, RX=%d\n", finConn.Socket.TXQueue, finConn.Socket.RXQueue)
	fmt.Printf("   Flags: Listening=%v, Established=%v\n", finConn.IsListening, finConn.IsEstablished)

	if len(finConn.StateHistory) > 1 {
		fmt.Printf("\n   State History:\n")
		for i, history := range finConn.StateHistory {
			state := history.State
			if !noColor {
				if cf, ok := stateColors[history.State]; ok {
					state = fmt.Sprintf(cf, history.State)
				}
			}
			fmt.Printf("     %2d. %s at %s", i+1, state, history.Timestamp.Format("15:04:05"))
			if history.Duration != "" {
				fmt.Printf(" (duration: %s)", history.Duration)
			}
			if history.TXQueue > 0 || history.RXQueue > 0 {
				fmt.Printf(" [TX:%d RX:%d]", history.TXQueue, history.RXQueue)
			}
			fmt.Println()
		}
	}
	fmt.Println(strings.Repeat("-", 80))
}

func displayConnections(sockets []Socket, format string, noColor bool, watchMode bool, showStats bool, showDurations bool, showFinDetails bool, showQueueInfo bool, showStateHistory bool, finTracker *FinTracker) {
	if len(sockets) == 0 && format != "json" {
		fmt.Println("No active TCP connections found")
		return
	}

	if watchMode && format == "table" && !showDurations && !showQueueInfo && !showStateHistory && !showFinDetails {
		stats := calculateStats(sockets, finTracker)
		fmt.Printf("%s - %d connections", time.Now().Format("2006-01-02 15:04:05"), stats.Total)
		if showStats {
			fmt.Printf(" [EST:%d LISTEN:%d FIN:%d]",
				stats.ByState["ESTABLISHED"],
				stats.ByState["LISTEN"],
				stats.FinConnections)
		}
		fmt.Println()
		return
	}

	if format == "json" {
		if sockets == nil {
			sockets = []Socket{}
		}
		var output interface{}
		if showFinDetails {
			finConns := finTracker.GetAllFinConnections()
			output = map[string]interface{}{
				"connections":     sockets,
				"fin_connections": finConns,
				"statistics":      calculateStats(sockets, finTracker),
			}
		} else if showStats {
			stats := calculateStats(sockets, finTracker)
			output = map[string]interface{}{
				"connections": sockets,
				"statistics":  stats,
			}
		} else {
			output = sockets
		}

		data, err := json.Marshal(output)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error marshaling JSON: %v\n", err)
			return
		}
		fmt.Println(string(data))
		return
	}

	headers := make([]string, 0, 8)
	widths := make([]int, 0, 8)

	headers = append(headers, "State", "Local Address", "Remote Address", "Process")
	widths = append(widths, len("State"), len("Local Address"), len("Remote Address"), len("Process"))

	if showDurations {
		headers = append(headers, "Duration")
		widths = append(widths, len("Duration"))
	}

	if showQueueInfo {
		headers = append(headers, "TX/RX")
		widths = append(widths, len("TX/RX"))
	}

	if showStateHistory {
		headers = append(headers, "Changes")
		widths = append(widths, len("Changes"))
	}

	for _, s := range sockets {
		if len(s.State) > widths[0] {
			widths[0] = len(s.State)
		}
		l := net.JoinHostPort(s.LocalIP, strconv.Itoa(s.LocalPort))
		r := net.JoinHostPort(s.RemoteIP, strconv.Itoa(s.RemotePort))
		if len(l) > widths[1] {
			widths[1] = len(l)
		}
		if len(r) > widths[2] {
			widths[2] = len(r)
		}
		processWidth := len(s.Process)
		if s.Resolved != "" {
			processWidth += len(s.Resolved) + 3
		}
		if processWidth > widths[3] {
			widths[3] = processWidth
		}
		if showDurations && len(s.Duration) > widths[4] {
			widths[4] = len(s.Duration)
		}
		if showQueueInfo {
			queueInfo := fmt.Sprintf("%d/%d", s.TXQueue, s.RXQueue)
			if len(queueInfo) > widths[4+boolInt(showDurations)] {
				widths[4+boolInt(showDurations)] = len(queueInfo)
			}
		}
		if showStateHistory {
			changes := fmt.Sprintf("%d", s.StateChanges)
			if len(changes) > widths[4+boolInt(showDurations)+boolInt(showQueueInfo)] {
				widths[4+boolInt(showDurations)+boolInt(showQueueInfo)] = len(changes)
			}
		}
	}

	fmt.Printf("\nACTIVE TCP CONNECTIONS:\n")
	headerFormat := ""
	for i := range headers {
		headerFormat += fmt.Sprintf("%%-%ds ", widths[i])
	}
	fmt.Printf(headerFormat+"\n", headersToInterface(headers)...)

	totalWidth := 0
	for _, w := range widths {
		totalWidth += w + 1
	}
	fmt.Println(strings.Repeat("-", totalWidth))

	displayedFinConns := make(map[string]bool)

	for _, s := range sockets {
		state := s.State
		if !noColor {
			if cf, ok := stateColors[s.State]; ok {
				state = fmt.Sprintf(cf, s.State)
			}
		}
		localAddr := net.JoinHostPort(s.LocalIP, strconv.Itoa(s.LocalPort))
		remoteAddr := net.JoinHostPort(s.RemoteIP, strconv.Itoa(s.RemotePort))
		process := s.Process
		if s.Resolved != "" {
			process = fmt.Sprintf("%s [%s]", process, s.Resolved)
		}

		fields := make([]interface{}, 0, 8)
		fields = append(fields, state+strings.Repeat(" ", widths[0]-len(s.State)), localAddr, remoteAddr, process)

		if showDurations {
			fields = append(fields, s.Duration)
		}

		if showQueueInfo {
			fields = append(fields, fmt.Sprintf("%d/%d", s.TXQueue, s.RXQueue))
		}

		if showStateHistory {
			fields = append(fields, fmt.Sprintf("%d", s.StateChanges))
		}

		rowFormat := ""
		for i := range fields {
			if i == 0 {
				rowFormat += "%s "
			} else {
				rowFormat += fmt.Sprintf("%%-%ds ", widths[i])
			}
		}
		fmt.Printf(rowFormat+"\n", fields...)

		if showFinDetails && finStates[s.State] {
			key := socketKey(s)
			if !displayedFinConns[key] {
				if finConn, exists := finTracker.GetFinConnection(s); exists {
					displayFinConnectionDetails(finConn, noColor)
					displayedFinConns[key] = true
				}
			}
		}
	}
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func headersToInterface(headers []string) []interface{} {
	result := make([]interface{}, len(headers))
	for i, h := range headers {
		result[i] = h
	}
	return result
}

func displaySummary(sockets []Socket, finTracker *FinTracker, noColor bool) {
	stats := calculateStats(sockets, finTracker)

	fmt.Printf("\nTCP CONNECTION SUMMARY:\n")
	fmt.Printf("   Total connections: %d\n", stats.Total)
	fmt.Printf("   IPv4 connections: %d\n", stats.IPv4Count)
	fmt.Printf("   IPv6 connections: %d\n", stats.IPv6Count)
	fmt.Printf("   Established connections: %d\n", stats.EstablishedCount)
	fmt.Printf("   Listening connections: %d\n", stats.ListeningCount)
	fmt.Printf("   FIN state connections: %d\n", stats.FinConnections)
	fmt.Printf("   Active FIN tracked: %d\n", stats.ActiveFinConnections)
	fmt.Printf("   Total state transitions: %d\n", stats.StateTransitions)
	fmt.Printf("   Timestamp: %s\n", stats.Timestamp.Format("2006-01-02 15:04:05"))

	fmt.Println("\n   By State:")
	type stateCount struct {
		state string
		count int
	}
	stateCounts := make([]stateCount, 0, len(stats.ByState))
	for state, count := range stats.ByState {
		stateCounts = append(stateCounts, stateCount{state, count})
	}
	sort.Slice(stateCounts, func(i, j int) bool {
		return stateCounts[i].count > stateCounts[j].count
	})

	for _, sc := range stateCounts {
		coloredState := sc.state
		if !noColor {
			if cf, ok := stateColors[sc.state]; ok {
				coloredState = fmt.Sprintf(cf, sc.state)
			}
		}
		fmt.Printf("     %-15s: %d\n", coloredState, sc.count)
	}

	fmt.Println("\n   Top Processes:")
	processes := make([]struct {
		name  string
		count int
	}, 0, len(stats.ByProcess))

	for name, count := range stats.ByProcess {
		processes = append(processes, struct {
			name  string
			count int
		}{name, count})
	}

	sort.Slice(processes, func(i, j int) bool {
		return processes[i].count > processes[j].count
	})

	for i, p := range processes {
		if i >= 10 {
			break
		}
		fmt.Printf("     %-30s: %d\n", p.name, p.count)
	}

	if stats.ActiveFinConnections > 0 {
		fmt.Printf("\n   FIN Connection States:\n")
		finConns := finTracker.GetAllFinConnections()
		finStateCounts := make(map[string]int)
		for _, conn := range finConns {
			finStateCounts[conn.Socket.State]++
		}
		for state, count := range finStateCounts {
			fmt.Printf("     %-15s: %d\n", state, count)
		}
	}
}

func clearScreen() {
	fmt.Print("\033[H\033[2J")
}

func setupSignalHandler() context.Context {
	ctx, _ := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	return ctx
}

func loadConfig(filename string) (*Config, error) {

	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, &ConnectionError{Op: "read config", Path: filename, Err: err}
	}

	config := Config{WatchInterval: DefaultWatchInterval}
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, &ConnectionError{Op: "parse config", Path: filename, Err: err}
	}

	config.ApplyDefaults()
	return &config, nil
}

func (c *Config) ApplyDefaults() {
	if c.TCPFile == "" {
		c.TCPFile = DefaultTCPFile
	}
	if c.TCP6File == "" {
		c.TCP6File = DefaultTCP6File
	}

	if c.ResolveTimeout == 0 {
		c.ResolveTimeout = DefaultResolveTimeout
	}
	if c.MaxProcessAge == 0 {
		c.MaxProcessAge = DefaultMaxProcessAge
	}
	if c.MaxConcurrentDNS == 0 {
		c.MaxConcurrentDNS = DefaultMaxConcurrentDNS
	}
	if c.SortBy == "" {
		c.SortBy = "state"
	}
	if c.Format == "" {
		c.Format = "table"
	}
}

func checkFileAccessibility(files ...string) error {
	for _, f := range files {
		if !safePath(f) {
			return &ConnectionError{Op: "access", Path: f, Err: errors.New("invalid path")}
		}
		if _, err := os.Stat(f); err == nil {
			if file, err := os.Open(f); err != nil {
				return &ConnectionError{Op: "access", Path: f, Err: fmt.Errorf("need root privileges: %w", err)}
			} else {
				file.Close()
			}
		}
	}
	return nil
}

func processCycle(cfg *Config, procManager *ProcessManager, finTracker *FinTracker, dnsResolver *DNSResolver) error {
	sockets, errs := readAllConnections(cfg.TCPFile, cfg.TCP6File, cfg.Verbose, cfg.MaxProcessAge, procManager)
	if len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintln(os.Stderr, e)
		}
		if len(sockets) == 0 && len(errs) == 2 {
			return fmt.Errorf("failed to read both TCP files")
		}
	}

	filteredSockets, err := filterSockets(sockets, cfg.State, cfg.LocalIP, cfg.RemoteIP, cfg.Process, cfg.Port, cfg.WatchFin)
	if err != nil {
		return err
	}

	for _, socket := range sockets {
		finTracker.Track(socket, socket.TXQueue, socket.RXQueue)
	}
	if len(errs) == 0 {
		finTracker.Reconcile(sockets)
	}
	for i := range filteredSockets {

		if duration, exists := finTracker.GetDuration(filteredSockets[i]); exists {
			filteredSockets[i].Duration = formatDuration(duration)
			filteredSockets[i].FirstSeen = time.Now().Add(-duration).Format("15:04:05")
		}

		if finConn, exists := finTracker.GetFinConnection(filteredSockets[i]); exists {
			filteredSockets[i].StateChanges = finConn.Socket.StateChanges
		}
	}

	sortedSockets := sortSockets(filteredSockets, cfg.SortBy, finTracker)

	if cfg.Resolve {
		resolveHosts(sortedSockets, cfg.ResolveTimeout, cfg.MaxConcurrentDNS, dnsResolver)
	}

	if cfg.Summary && cfg.Format == "json" {
		cfg.ShowStats = true
	}
	if cfg.Summary && cfg.Format != "json" {
		displaySummary(sortedSockets, finTracker, cfg.NoColor)
	} else {
		displayConnections(sortedSockets, cfg.Format, cfg.NoColor, cfg.WatchInterval > 0, cfg.ShowStats, cfg.ShowDurations, cfg.ShowFinDetails, cfg.ShowQueueInfo, cfg.ShowStateHistory, finTracker)
	}

	return nil
}

func formatDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm%ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%dh%dm", int(d.Hours()), int(d.Minutes())%60)
}

func runApplication(ctx context.Context, cfg *Config) error {
	procManager := NewProcessManager()
	finTracker := NewFinTracker()
	dnsResolver := NewDNSResolver(DNSCacheTTL)

	defer func() {
		finTracker.Cleanup()
		dnsResolver.Cleanup()
	}()

	if cfg.WatchInterval > 0 && cfg.Format == "table" {
		mode := "all connections"
		if cfg.WatchFin {
			mode = "FIN state connections"
		}
		fmt.Printf("Monitoring TCP %s every %v. Press Ctrl+C to stop.\n", mode, cfg.WatchInterval)
		if cfg.ShowFinDetails {
			fmt.Printf("FIN connection details enabled - showing state history and close reasons\n")
		}
	}

	var lastRun time.Time
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	go func() {
		for {
			select {
			case <-ticker.C:
				finTracker.Cleanup()
				dnsResolver.Cleanup()
			case <-ctx.Done():
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
			if cfg.WatchInterval > 0 && cfg.WatchInterval < MinWatchInterval {
				if time.Since(lastRun) < MinWatchInterval {
					time.Sleep(MinWatchInterval - time.Since(lastRun))
				}
			}

			if cfg.WatchInterval > 0 && cfg.Format == "table" && !cfg.NoColor {
				clearScreen()
			}

			if err := processCycle(cfg, procManager, finTracker, dnsResolver); err != nil {
				return err
			}

			if cfg.WatchInterval <= 0 {
				return nil
			}

			lastRun = time.Now()
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(cfg.WatchInterval):
			}
		}
	}
}

func main() {
	if runtime.GOOS != "linux" {
		fmt.Fprintln(os.Stderr, "This program requires Linux /proc filesystem")
		os.Exit(1)
	}

	tcpFile := flag.String("tcp-file", DefaultTCPFile, "Path to TCP file")
	tcp6File := flag.String("tcp6-file", DefaultTCP6File, "Path to TCP6 file")
	watchInterval := flag.Duration("watch", DefaultWatchInterval, "Refresh interval")
	state := flag.String("state", "", "Filter by state (ESTABLISHED, LISTEN, ...)")
	localIP := flag.String("local-ip", "", "Filter by local IP or subnet")
	remoteIP := flag.String("remote-ip", "", "Filter by remote IP or subnet")
	port := flag.Int("port", 0, "Filter by local or remote port")
	process := flag.String("process", "", "Filter by process substring")
	sortBy := flag.String("sort", "state", "Sort by: state, local_ip, remote_ip, port, process, duration")
	format := flag.String("format", "table", "Output format: table, json")
	noColor := flag.Bool("no-color", false, "Disable colored output")
	verbose := flag.Bool("verbose", false, "Verbose logging")
	resolve := flag.Bool("resolve", false, "Resolve remote IPs to hostnames")
	resolveTimeout := flag.Duration("resolve-timeout", DefaultResolveTimeout, "DNS resolve timeout")
	maxConcurrentDNS := flag.Int("max-dns", DefaultMaxConcurrentDNS, "Maximum concurrent DNS lookups")
	showStats := flag.Bool("stats", false, "Show statistics in output")
	summary := flag.Bool("summary", false, "Show summary only")
	configFile := flag.String("config", "", "Configuration file (JSON)")
	maxProcessAge := flag.Duration("max-process-age", DefaultMaxProcessAge, "Maximum age of process cache")
	watchFin := flag.Bool("watch-fin", false, "Watch only FIN state connections")
	showDurations := flag.Bool("show-durations", false, "Show connection durations")
	showFinDetails := flag.Bool("show-fin-details", false, "Show detailed FIN connection information")
	showQueueInfo := flag.Bool("show-queue", false, "Show TX/RX queue information")
	showStateHistory := flag.Bool("show-state-history", false, "Show state change history")
	flag.Parse()

	var config *Config
	if *configFile != "" {
		var err error
		config, err = loadConfig(*configFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading config file: %v\n", err)
			os.Exit(1)
		}
	} else {
		config = &Config{
			TCPFile:          *tcpFile,
			TCP6File:         *tcp6File,
			WatchInterval:    *watchInterval,
			State:            *state,
			LocalIP:          *localIP,
			RemoteIP:         *remoteIP,
			Port:             *port,
			Process:          *process,
			SortBy:           *sortBy,
			Format:           *format,
			NoColor:          *noColor,
			Verbose:          *verbose,
			ShowStats:        *showStats,
			Resolve:          *resolve,
			ResolveTimeout:   *resolveTimeout,
			Summary:          *summary,
			MaxProcessAge:    *maxProcessAge,
			MaxConcurrentDNS: *maxConcurrentDNS,
			WatchFin:         *watchFin,
			ShowDurations:    *showDurations,
			ShowFinDetails:   *showFinDetails,
			ShowQueueInfo:    *showQueueInfo,
			ShowStateHistory: *showStateHistory,
		}
		config.ApplyDefaults()
	}

	if err := validateConfig(config); err != nil {
		fmt.Fprintf(os.Stderr, "Configuration error: %v\n", err)
		os.Exit(1)
	}

	if err := checkFileAccessibility(config.TCPFile, config.TCP6File); err != nil {
		fmt.Fprintf(os.Stderr, "File access error: %v\n", err)
		os.Exit(1)
	}

	ctx := setupSignalHandler()

	if err := runApplication(ctx, config); err != nil {
		fmt.Fprintf(os.Stderr, "Application error: %v\n", err)
		os.Exit(1)
	}
}

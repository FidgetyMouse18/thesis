package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

type TestConfig struct {
	FirewallIP     string        `json:"firewall_ip"`
	Ports          []int         `json:"ports"`
	Duration       time.Duration `json:"duration_seconds"`
	TargetPPS      int64         `json:"target_pps"`
	NumGoroutines  int           `json:"num_goroutines"`
	TestType       string        `json:"test_type"`
	PiID           string        `json:"pi_id"`
	
	FileSize       int64  `json:"file_size_mb"`
	ServerIP       string `json:"server_ip"`
	ServerPort     int    `json:"server_port"`
	ConcurrentDL   int    `json:"concurrent_downloads"`
	FilePath       string `json:"file_path"`
}

type TestResults struct {
	PiID               string        `json:"pi_id"`
	TestType           string        `json:"test_type"`
	FirewallIP         string        `json:"firewall_ip"`
	Timestamp          time.Time     `json:"timestamp"`
	Duration           time.Duration `json:"actual_duration_seconds"`
	PacketsSent        int64         `json:"packets_sent"`
	PacketsSuccessful  int64         `json:"packets_successful"`
	PacketsFailed      int64         `json:"packets_failed"`
	ActualPPS          float64       `json:"actual_pps"`
	TargetPPS          int64         `json:"target_pps"`
	Goroutines         int           `json:"goroutines_used"`
	PortsTargeted      []int         `json:"ports_targeted"`
	SuccessRate        float64       `json:"success_rate"`
	Note               string        `json:"note"`
	
	BytesTransferred   int64   `json:"bytes_transferred"`
	TransferRate       float64 `json:"transfer_rate_mbps"`
	FilesTransferred   int     `json:"files_transferred"`
	FileSize           int64   `json:"file_size_bytes"`
	ConcurrentStreams  int     `json:"concurrent_streams"`
	AverageLatency     float64 `json:"average_latency_ms"`
}

type PacketGenerator struct {
	config      TestConfig
	results     TestResults
	packetsSent int64
	packetsOK   int64
	packetsFail int64
	startTime   time.Time
	ctx         context.Context
	cancel      context.CancelFunc
}

func NewPacketGenerator(config TestConfig) *PacketGenerator {
	ctx, cancel := context.WithTimeout(context.Background(), config.Duration)
	
	return &PacketGenerator{
		config: config,
		ctx:    ctx,
		cancel: cancel,
		results: TestResults{
			PiID:          config.PiID,
			TestType:      config.TestType,
			FirewallIP:    config.FirewallIP,
			Timestamp:     time.Now(),
			TargetPPS:     config.TargetPPS,
			Goroutines:    config.NumGoroutines,
			PortsTargeted: config.Ports,
			Note:          "High-performance Go-based firewall stress test",
		},
	}
}

func (pg *PacketGenerator) sendTCPSyn(address string) bool {
	conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func (pg *PacketGenerator) sendHTTPRequest(address string) bool {
	url := fmt.Sprintf("http://%s/", address)
	
	client := &http.Client{
		Timeout: 500 * time.Millisecond,
	}
	
	resp, err := client.Get(url)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	
	_, err = io.ReadAll(resp.Body)
	return err == nil
}

func (pg *PacketGenerator) packetWorker(workerID int, packetsPerWorker int64, wg *sync.WaitGroup) {
	defer wg.Done()
	
	intervalNs := time.Second.Nanoseconds() / packetsPerWorker
	ticker := time.NewTicker(time.Duration(intervalNs))
	defer ticker.Stop()
	
	portIndex := 0
	packetCount := int64(0)
	
	log.Printf("Worker %d starting - target: %d PPS", workerID, packetsPerWorker)
	
	for {
		select {
		case <-pg.ctx.Done():
			log.Printf("Worker %d stopping after %d packets", workerID, packetCount)
			return
		case <-ticker.C:
			port := pg.config.Ports[portIndex%len(pg.config.Ports)]
			address := fmt.Sprintf("%s:%d", pg.config.FirewallIP, port)
			
			var success bool
			if pg.config.TestType == "throughput" || pg.config.TestType == "coordinated" {
				success = pg.sendHTTPRequest(address)
			} else {
				success = pg.sendTCPSyn(address)
			}
			
			if success {
				atomic.AddInt64(&pg.packetsOK, 1)
			} else {
				atomic.AddInt64(&pg.packetsFail, 1)
			}
			
			atomic.AddInt64(&pg.packetsSent, 1)
			packetCount++
			portIndex++
		}
	}
}

func (pg *PacketGenerator) Run() TestResults {
	pg.startTime = time.Now()
	
	packetsPerWorker := pg.config.TargetPPS / int64(pg.config.NumGoroutines)
	
	log.Printf("Starting stress test:")
	log.Printf("  Target: %d PPS across %d goroutines (%d PPS each)", 
		pg.config.TargetPPS, pg.config.NumGoroutines, packetsPerWorker)
	log.Printf("  Duration: %v", pg.config.Duration)
	log.Printf("  Firewall: %s", pg.config.FirewallIP)
	log.Printf("  Ports: %v", pg.config.Ports)
	
	var wg sync.WaitGroup
	for i := 0; i < pg.config.NumGoroutines; i++ {
		wg.Add(1)
		go pg.packetWorker(i, packetsPerWorker, &wg)
	}
	
	wg.Wait()
	
	actualDuration := time.Since(pg.startTime)
	totalPackets := atomic.LoadInt64(&pg.packetsSent)
	successfulPackets := atomic.LoadInt64(&pg.packetsOK)
	failedPackets := atomic.LoadInt64(&pg.packetsFail)
	
	pg.results.Duration = actualDuration
	pg.results.PacketsSent = totalPackets
	pg.results.PacketsSuccessful = successfulPackets
	pg.results.PacketsFailed = failedPackets
	pg.results.ActualPPS = float64(totalPackets) / actualDuration.Seconds()
	pg.results.SuccessRate = float64(successfulPackets) / float64(totalPackets)
	
	log.Printf("Test completed:")
	log.Printf("  Packets sent: %d", totalPackets)
	log.Printf("  Success rate: %.2f%%", pg.results.SuccessRate*100)
	log.Printf("  Actual PPS: %.0f", pg.results.ActualPPS)
	
	return pg.results
}

type FileTransferTester struct {
	config      TestConfig
	results     TestResults
	startTime   time.Time
	bytesTotal  int64
	filesTotal  int64
}

func NewFileTransferTester(config TestConfig) *FileTransferTester {
	return &FileTransferTester{
		config: config,
		results: TestResults{
			PiID:       config.PiID,
			TestType:   config.TestType,
			FirewallIP: config.FirewallIP,
			Timestamp:  time.Now(),
		},
	}
}

func GenerateTestFile(path string, sizeMB int64) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()
	
	sizeBytes := sizeMB * 1024 * 1024
	buffer := make([]byte, 1024*1024)
	
	rand.Read(buffer)
	
	written := int64(0)
	for written < sizeBytes {
		toWrite := int64(len(buffer))
		if written + toWrite > sizeBytes {
			toWrite = sizeBytes - written
		}
		
		n, err := file.Write(buffer[:toWrite])
		if err != nil {
			return err
		}
		written += int64(n)
	}
	
	log.Printf("Generated test file: %s (%d MB)", path, sizeMB)
	return nil
}

func (ft *FileTransferTester) RunFileServer() TestResults {
	ft.startTime = time.Now()
	
	testDir := "./test_files"
	os.MkdirAll(testDir, 0755)
	
	fileName := fmt.Sprintf("test_%dmb.bin", ft.config.FileSize)
	filePath := filepath.Join(testDir, fileName)
	
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		log.Printf("Generating test file: %s", filePath)
		if err := GenerateTestFile(filePath, ft.config.FileSize); err != nil {
			log.Printf("Error generating test file: %v", err)
			ft.results.Note = fmt.Sprintf("Error generating test file: %v", err)
			return ft.results
		}
	}
	
	mux := http.NewServeMux()
	
	mux.HandleFunc("/files/", func(w http.ResponseWriter, r *http.Request) {
		log.Printf("File request: %s from %s", r.URL.Path, r.RemoteAddr)
		
		fileName := filepath.Base(r.URL.Path)
		fullPath := filepath.Join(testDir, fileName)
		
		if _, err := os.Stat(fullPath); os.IsNotExist(err) {
			http.NotFound(w, r)
			return
		}
		
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-cache")
		
		http.ServeFile(w, r, fullPath)
		
		if fi, err := os.Stat(fullPath); err == nil {
			atomic.AddInt64(&ft.bytesTotal, fi.Size())
			atomic.AddInt64(&ft.filesTotal, 1)
		}
	})
	
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "File server ready - %s", serverPiID)
	})
	
	mux.HandleFunc("/list", func(w http.ResponseWriter, r *http.Request) {
		files, err := filepath.Glob(filepath.Join(testDir, "*.bin"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		
		fileList := make([]map[string]interface{}, 0)
		for _, file := range files {
			if fi, err := os.Stat(file); err == nil {
				fileList = append(fileList, map[string]interface{}{
					"name": filepath.Base(file),
					"size": fi.Size(),
					"url":  fmt.Sprintf("/files/%s", filepath.Base(file)),
				})
			}
		}
		
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"files": fileList,
			"server": serverPiID,
		})
	})
	
	port := ft.config.ServerPort
	if port == 0 {
		port = 9000
	}
	
	log.Printf("Starting file server on port %d", port)
	log.Printf("Test file available at: http://localhost:%d/files/%s", port, fileName)
	
	server := &http.Server{
		Addr:    fmt.Sprintf(":%d", port),
		Handler: mux,
	}
	
	go func() {
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("File server error: %v", err)
		}
	}()
	
	time.Sleep(ft.config.Duration)
	
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	server.Shutdown(ctx)
	
	duration := time.Since(ft.startTime)
	bytesTransferred := atomic.LoadInt64(&ft.bytesTotal)
	filesTransferred := atomic.LoadInt64(&ft.filesTotal)
	
	ft.results.Duration = duration
	ft.results.BytesTransferred = bytesTransferred
	ft.results.FilesTransferred = int(filesTransferred)
	ft.results.TransferRate = float64(bytesTransferred) / (1024 * 1024) / duration.Seconds()
	ft.results.Note = fmt.Sprintf("File server - served %d files, %.2f MB total", 
		filesTransferred, float64(bytesTransferred)/(1024*1024))
	
	log.Printf("File server completed:")
	log.Printf("  Files served: %d", filesTransferred)
	log.Printf("  Bytes transferred: %d", bytesTransferred)
	log.Printf("  Transfer rate: %.2f MB/s", ft.results.TransferRate)
	
	return ft.results
}

func (ft *FileTransferTester) RunFileDownload() TestResults {
	ft.startTime = time.Now()
	
	fileName := fmt.Sprintf("test_%dmb.bin", ft.config.FileSize)
	url := fmt.Sprintf("http://%s:%d/files/%s", ft.config.ServerIP, ft.config.ServerPort, fileName)
	
	log.Printf("Starting file download test from: %s", url)
	log.Printf("Concurrent downloads: %d", ft.config.ConcurrentDL)
	
	var wg sync.WaitGroup
	var totalBytes int64
	var totalFiles int64
	var totalLatency int64
	
	startTime := time.Now()
	
	for i := 0; i < ft.config.ConcurrentDL; i++ {
		wg.Add(1)
		go func(downloadID int) {
			defer wg.Done()
			
			downloadStart := time.Now()
			
			client := &http.Client{
				Timeout: ft.config.Duration + (30 * time.Second),
			}
			
			resp, err := client.Get(url)
			if err != nil {
				log.Printf("Download %d failed: %v", downloadID, err)
				return
			}
			defer resp.Body.Close()
			
			if resp.StatusCode != http.StatusOK {
				log.Printf("Download %d failed with status: %d", downloadID, resp.StatusCode)
				return
			}
			
			bytes, err := io.Copy(io.Discard, resp.Body)
			if err != nil {
				log.Printf("Download %d read error: %v", downloadID, err)
				return
			}
			
			downloadDuration := time.Since(downloadStart)
			
			atomic.AddInt64(&totalBytes, bytes)
			atomic.AddInt64(&totalFiles, 1)
			atomic.AddInt64(&totalLatency, downloadDuration.Milliseconds())
			
			log.Printf("Download %d completed: %d bytes in %v (%.2f MB/s)", 
				downloadID, bytes, downloadDuration, 
				float64(bytes)/(1024*1024)/downloadDuration.Seconds())
			
		}(i)
	}
	
	wg.Wait()
	
	duration := time.Since(startTime)
	bytesTransferred := atomic.LoadInt64(&totalBytes)
	filesTransferred := atomic.LoadInt64(&totalFiles)
	totalLatencyMs := atomic.LoadInt64(&totalLatency)
	
	ft.results.Duration = duration
	ft.results.BytesTransferred = bytesTransferred  
	ft.results.FilesTransferred = int(filesTransferred)
	ft.results.TransferRate = float64(bytesTransferred) / (1024 * 1024) / duration.Seconds()
	ft.results.ConcurrentStreams = ft.config.ConcurrentDL
	
	if filesTransferred > 0 {
		ft.results.AverageLatency = float64(totalLatencyMs) / float64(filesTransferred)
	}
	
	ft.results.Note = fmt.Sprintf("Downloaded %d files, %.2f MB total, %.2f MB/s average", 
		filesTransferred, float64(bytesTransferred)/(1024*1024), ft.results.TransferRate)
	
	log.Printf("File download test completed:")
	log.Printf("  Files downloaded: %d", filesTransferred)
	log.Printf("  Bytes transferred: %d", bytesTransferred)
	log.Printf("  Transfer rate: %.2f MB/s", ft.results.TransferRate)
	log.Printf("  Average latency: %.2f ms", ft.results.AverageLatency)
	
	return ft.results
}

var currentTest *PacketGenerator
var currentFileTest *FileTransferTester
var testMutex sync.Mutex
var serverPiID string

func TestHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	
	var requestData struct {
		TestType string                 `json:"test_type"`
		Params   map[string]interface{} `json:"params"`
	}
	
	if err := json.NewDecoder(r.Body).Decode(&requestData); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}
	
	testMutex.Lock()
	defer testMutex.Unlock()
	
	config := TestConfig{
		PiID:          serverPiID,
		TestType:      requestData.TestType,
		Duration:      30 * time.Second, // Default
		NumGoroutines: 1000,             // High parallelism
		Ports:         []int{80},
	}
	
	if firewallIP, ok := requestData.Params["firewall_ip"].(string); ok {
		config.FirewallIP = firewallIP
	}
	if duration, ok := requestData.Params["duration"].(float64); ok {
		config.Duration = time.Duration(duration) * time.Second
	}
	
	if fileSize, ok := requestData.Params["file_size_mb"].(float64); ok {
		config.FileSize = int64(fileSize)
	}
	if serverIP, ok := requestData.Params["server_ip"].(string); ok {
		config.ServerIP = serverIP
	}
	if serverPort, ok := requestData.Params["server_port"].(float64); ok {
		config.ServerPort = int(serverPort)
	}
	if concurrentDL, ok := requestData.Params["concurrent_downloads"].(float64); ok {
		config.ConcurrentDL = int(concurrentDL)
	}

	switch requestData.TestType {
	case "benchmark":
		config.TargetPPS = 500000
		config.Ports = []int{80}
	case "throughput":
		config.TargetPPS = 100000
		config.Ports = []int{80}
	case "stress":
		config.TargetPPS = 1000000
		config.Ports = []int{80, 443, 8080, 8443}
	case "coordinated":
		config.TargetPPS = 150000
		config.Ports = []int{80}
	case "latency":
		config.TargetPPS = 25000
		config.Ports = []int{80}
	case "file-server":
		if config.FileSize == 0 {
			config.FileSize = 100
		}
		if config.ServerPort == 0 {
			config.ServerPort = 9000
		}
	case "file-download":
		if config.FileSize == 0 {
			config.FileSize = 100
		}
		if config.ServerPort == 0 {
			config.ServerPort = 9000
		}
		if config.ConcurrentDL == 0 {
			config.ConcurrentDL = 1
		}
	default:
		config.TargetPPS = 50000
	}
	
	response := map[string]interface{}{
		"status":    "started",
		"test_type": requestData.TestType,
		"duration":  config.Duration.Seconds(),
	}
	
	if requestData.TestType == "file-server" || requestData.TestType == "file-download" {
		currentFileTest = NewFileTransferTester(config)
		go func() {
			if requestData.TestType == "file-server" {
				currentFileTest.RunFileServer()
			} else {
				currentFileTest.RunFileDownload()
			}
		}()
		
		response["file_size_mb"] = config.FileSize
		if requestData.TestType == "file-download" {
			response["server_ip"] = config.ServerIP
			response["server_port"] = config.ServerPort
			response["concurrent_downloads"] = config.ConcurrentDL
		}
	} else {
		currentTest = NewPacketGenerator(config)
		go func() {
			currentTest.Run()
		}()
		
		response["target_pps"] = config.TargetPPS
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

func StatusHandler(w http.ResponseWriter, r *http.Request) {
	testMutex.Lock()
	defer testMutex.Unlock()
	
	if currentFileTest != nil {
		elapsed := time.Since(currentFileTest.startTime)
		bytesTransferred := atomic.LoadInt64(&currentFileTest.bytesTotal)
		filesTransferred := atomic.LoadInt64(&currentFileTest.filesTotal)
		
		transferRate := float64(bytesTransferred) / (1024 * 1024) / elapsed.Seconds()
		
		if elapsed >= currentFileTest.config.Duration {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"status": "completed",
				"results": map[string]interface{}{
					"test_type":         currentFileTest.config.TestType,
					"bytes_transferred": bytesTransferred,
					"files_transferred": filesTransferred,
					"transfer_rate":     transferRate,
					"duration":          elapsed.Seconds(),
				},
			})
		} else {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"status":            "running",
				"elapsed":           elapsed.Seconds(),
				"bytes_transferred": bytesTransferred,
				"files_transferred": filesTransferred,
				"transfer_rate":     transferRate,
			})
		}
		return
	}
	
	if currentTest == nil && currentFileTest == nil {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "idle"})
		return
	}
	
	select {
	case <-currentTest.ctx.Done():
		results := currentTest.results
		results.PacketsSent = atomic.LoadInt64(&currentTest.packetsSent)
		results.PacketsSuccessful = atomic.LoadInt64(&currentTest.packetsOK)
		results.PacketsFailed = atomic.LoadInt64(&currentTest.packetsFail)
		
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":  "completed",
			"results": results,
		})
	default:
		elapsed := time.Since(currentTest.startTime)
		packetsSent := atomic.LoadInt64(&currentTest.packetsSent)
		currentPPS := float64(packetsSent) / elapsed.Seconds()
		
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":      "running",
			"elapsed":     elapsed.Seconds(),
			"packets":     packetsSent,
			"current_pps": currentPPS,
		})
	}
}

func ResultsHandler(w http.ResponseWriter, r *http.Request) {
	testMutex.Lock()
	defer testMutex.Unlock()
	
	if currentFileTest != nil {
		results := currentFileTest.results
		results.BytesTransferred = atomic.LoadInt64(&currentFileTest.bytesTotal)
		results.FilesTransferred = int(atomic.LoadInt64(&currentFileTest.filesTotal))
		
		if currentFileTest.startTime.IsZero() == false {
			elapsed := time.Since(currentFileTest.startTime)
			results.Duration = elapsed
			results.TransferRate = float64(results.BytesTransferred) / (1024 * 1024) / elapsed.Seconds()
		}
		
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(results)
		return
	}
	
	if currentTest == nil {
		http.Error(w, "No test available", http.StatusNotFound)
		return
	}
	
	results := currentTest.results
	results.PacketsSent = atomic.LoadInt64(&currentTest.packetsSent)
	results.PacketsSuccessful = atomic.LoadInt64(&currentTest.packetsOK)
	results.PacketsFailed = atomic.LoadInt64(&currentTest.packetsFail)
	
	if results.PacketsSent > 0 {
		results.ActualPPS = float64(results.PacketsSent) / time.Since(currentTest.startTime).Seconds()
		results.SuccessRate = float64(results.PacketsSuccessful) / float64(results.PacketsSent)
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(results)
}

func FileListHandler(w http.ResponseWriter, r *http.Request) {
	testDir := "./test_files"
	
	files, err := filepath.Glob(filepath.Join(testDir, "*.bin"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	
	fileList := make([]map[string]interface{}, 0)
	for _, file := range files {
		if fi, err := os.Stat(file); err == nil {
			fileList = append(fileList, map[string]interface{}{
				"name":    filepath.Base(file),
				"size_mb": fi.Size() / (1024 * 1024),
				"size":    fi.Size(),
			})
		}
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"files":  fileList,
		"server": serverPiID,
	})
}

func main() {
	var (
		port       = flag.Int("port", 8080, "HTTP server port")
		standalone = flag.Bool("standalone", false, "Run standalone test")
		targetPPS  = flag.Int64("pps", 100000, "Target packets per second")
		duration   = flag.Duration("duration", 30*time.Second, "Test duration")
		firewallIP = flag.String("firewall", "", "Firewall IP address")
		goroutines = flag.Int("goroutines", 1000, "Number of goroutines")
		piID       = flag.String("pi-id", "pi1", "Pi identifier (pi1, pi2, pi3, pi4)")
	)
	flag.Parse()
	
	serverPiID = *piID
	
	if *standalone {
		if *firewallIP == "" {
			log.Fatal("Firewall IP required for standalone mode")
		}
		
		config := TestConfig{
			FirewallIP:    *firewallIP,
			Ports:         []int{80},
			Duration:      *duration,
			TargetPPS:     *targetPPS,
			NumGoroutines: *goroutines,
			TestType:      "standalone",
			PiID:          "standalone",
		}
		
		generator := NewPacketGenerator(config)
		results := generator.Run()
		
		output, _ := json.MarshalIndent(results, "", "  ")
		fmt.Println(string(output))
		return
	}
	
	http.HandleFunc("/test", TestHandler)
	http.HandleFunc("/status", StatusHandler)
	http.HandleFunc("/results", ResultsHandler)
	http.HandleFunc("/files", FileListHandler)
	
	log.Printf("High-performance firewall stress tester starting on port %d", *port)
	log.Printf("Ready for coordinator commands...")
	
	if err := http.ListenAndServe(fmt.Sprintf(":%d", *port), nil); err != nil {
		log.Fatal("Server failed:", err)
	}
}
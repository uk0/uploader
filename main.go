// main.go
package main

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	_ "errors"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ===== 静态资源嵌入 =====

//go:embed web/*
var webFS embed.FS

// ===== 元信息结构 =====

type Meta struct {
	FileID      string `json:"file_id"`
	Filename    string `json:"filename"`
	Size        int64  `json:"size"`
	ChunkSize   int64  `json:"chunk_size"`
	TotalChunks int64  `json:"total_chunks"`
	Sha256Total string `json:"sha256,omitempty"`
	CreatedAt   int64  `json:"created_at"`
}

type Status struct {
	Meta           Meta    `json:"meta"`
	ReceivedChunks []int64 `json:"received_chunks"`
	Missing        []int64 `json:"missing"`
}

var (
	addr        string
	dataDir     string
	sharedToken string

	mutexes      = &sync.Map{} // file_id -> *sync.Mutex
	filenameSafe = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
)

func main() {
	flag.StringVar(&addr, "addr", ":38892", "listen addr")
	flag.StringVar(&dataDir, "data", "./data", "data dir")
	flag.StringVar(&sharedToken, "token", "", "shared auth token (optional)")
	flag.Parse()

	must(os.MkdirAll(filepath.Join(dataDir, "uploads"), 0o755))
	must(os.MkdirAll(filepath.Join(dataDir, "complete"), 0o755))

	mux := http.NewServeMux()
	mux.HandleFunc("/", serveIndex)
	mux.Handle("/web/", http.StripPrefix("/web/", http.FileServer(http.FS(webFS))))

	// API
	mux.HandleFunc("/upload/init", withAuth(handleInit))
	mux.HandleFunc("/upload/status", withAuth(handleStatus))
	mux.HandleFunc("/upload/chunk", withAuth(handleChunk))
	mux.HandleFunc("/upload/complete", withAuth(handleComplete))

	// 限制 MIME（某些系统没注册 .webmanifest等）
	_ = mime.AddExtensionType(".js", "text/javascript; charset=utf-8")
	_ = mime.AddExtensionType(".css", "text/css; charset=utf-8")
	_ = mime.AddExtensionType(".html", "text/html; charset=utf-8")

	srv := &http.Server{
		Addr:              addr,
		Handler:           logMiddleware(mux),
		ReadHeaderTimeout: 15 * time.Second,
	}

	log.Printf("listening on %s  data=%s", addr, dataDir)
	log.Fatal(srv.ListenAndServe())
}

func serveIndex(w http.ResponseWriter, r *http.Request) {
	// 单页应用：根路径返回内嵌的 web/index.html
	f, err := webFS.Open("web/index.html")
	if err != nil {
		http.Error(w, "index not found", 500)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.Copy(w, f)
}

func withAuth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if sharedToken != "" && r.Header.Get("X-Auth-Token") != sharedToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h(w, r)
	}
}

func logMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		lrw := &loggingResponseWriter{ResponseWriter: w, statusCode: 200}
		next.ServeHTTP(lrw, r)
		log.Printf("%s %s %d %s", r.Method, r.URL.String(), lrw.statusCode, time.Since(start))
	})
}

type loggingResponseWriter struct {
	http.ResponseWriter
	statusCode int
}

func (lrw *loggingResponseWriter) WriteHeader(code int) {
	lrw.statusCode = code
	lrw.ResponseWriter.WriteHeader(code)
}

// ===== API 实现 =====

func handleInit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}
	var m Meta
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&m); err != nil {
		http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
		return
	}
	if m.Size <= 0 || m.ChunkSize <= 0 || m.Filename == "" {
		http.Error(w, "missing fields", http.StatusBadRequest)
		return
	}
	if !filenameSafe.MatchString(m.Filename) {
		http.Error(w, "filename not safe", http.StatusBadRequest)
		return
	}
	m.TotalChunks = (m.Size + m.ChunkSize - 1) / m.ChunkSize
	if m.TotalChunks <= 0 {
		http.Error(w, "invalid total chunks", http.StatusBadRequest)
		return
	}
	// 客户端可传稳定 file_id（基于 name+size+mtime 的 hash）；为空则服务端生成
	if m.FileID == "" {
		m.FileID = genFileID(m.Filename, m.Size, m.ChunkSize)
	}
	m.CreatedAt = time.Now().Unix()

	base := uploadDir(m.FileID)
	metaPath := filepath.Join(base, "meta.json")

	// 幂等：存在则直接返回
	if exists(metaPath) {
		existing, err := loadMeta(metaPath)
		if err != nil {
			http.Error(w, "load meta: "+err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, existing)
		return
	}

	if err := os.MkdirAll(base, 0o755); err != nil {
		http.Error(w, "mkdir: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if err := saveMeta(metaPath, &m); err != nil {
		http.Error(w, "save meta: "+err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, m)
}

func handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "use GET", http.StatusMethodNotAllowed)
		return
	}
	fileID := r.URL.Query().Get("file_id")
	if fileID == "" {
		http.Error(w, "file_id required", http.StatusBadRequest)
		return
	}
	m, err := loadMeta(filepath.Join(uploadDir(fileID), "meta.json"))
	if err != nil {
		http.Error(w, "load meta: "+err.Error(), http.StatusNotFound)
		return
	}
	received := scanReceived(fileID, m.TotalChunks, m.ChunkSize, m.Size)
	missing := make([]int64, 0, m.TotalChunks)
	for i := int64(0); i < m.TotalChunks; i++ {
		if !receivedMapContains(received, i) {
			missing = append(missing, i)
		}
	}
	writeJSON(w, Status{Meta: *m, ReceivedChunks: received, Missing: missing})
}

func handleChunk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		http.Error(w, "use PUT", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	fileID := q.Get("file_id")
	idxStr := q.Get("index")
	if fileID == "" || idxStr == "" {
		http.Error(w, "file_id & index required", http.StatusBadRequest)
		return
	}
	index, err := strconv.ParseInt(idxStr, 10, 64)
	if err != nil || index < 0 {
		http.Error(w, "bad index", http.StatusBadRequest)
		return
	}
	metaPath := filepath.Join(uploadDir(fileID), "meta.json")
	m, err := loadMeta(metaPath)
	if err != nil {
		http.Error(w, "load meta: "+err.Error(), http.StatusNotFound)
		return
	}
	if index >= m.TotalChunks {
		http.Error(w, "index out of range", http.StatusBadRequest)
		return
	}

	// 期望大小（最后一块可能更小）
	exp := chunkSizeForIndex(m, index)
	reader := http.MaxBytesReader(w, r.Body, exp+1<<20)

	base := uploadDir(fileID)
	tmpPath := filepath.Join(base, chunkName(index)+".tmp")
	partPath := filepath.Join(base, chunkName(index)+".part")

	// 已存在且大小正确：直接 200
	if fi, err := os.Stat(partPath); err == nil && fi.Size() == exp {
		w.WriteHeader(http.StatusOK)
		return
	}

	// 计算 sha256 + 落盘
	h := sha256.New()
	f, err := os.Create(tmpPath)
	if err != nil {
		http.Error(w, "create tmp: "+err.Error(), http.StatusInternalServerError)
		return
	}
	written, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(reader, exp+1<<20))
	cerr := f.Close()
	if err != nil {
		_ = os.Remove(tmpPath)
		http.Error(w, "write chunk: "+err.Error(), http.StatusBadRequest)
		return
	}
	if cerr != nil {
		_ = os.Remove(tmpPath)
		http.Error(w, "close tmp: "+cerr.Error(), http.StatusInternalServerError)
		return
	}
	if written != exp {
		_ = os.Remove(tmpPath)
		http.Error(w, fmt.Sprintf("bad chunk size: got=%d want=%d", written, exp), http.StatusBadRequest)
		return
	}

	// 客户端可选分片校验
	if want := r.Header.Get("X-Chunk-Sha256"); want != "" {
		got := hex.EncodeToString(h.Sum(nil))
		if !strings.EqualFold(want, got) {
			_ = os.Remove(tmpPath)
			http.Error(w, "sha256 mismatch", http.StatusBadRequest)
			return
		}
	}

	// 原子替换
	if err := os.Rename(tmpPath, partPath); err != nil {
		_ = os.Remove(tmpPath)
		http.Error(w, "rename: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func handleComplete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}
	fileID := r.URL.Query().Get("file_id")
	if fileID == "" {
		http.Error(w, "file_id required", http.StatusBadRequest)
		return
	}
	lock := getLock(fileID)
	lock.Lock()
	defer lock.Unlock()

	metaPath := filepath.Join(uploadDir(fileID), "meta.json")
	m, err := loadMeta(metaPath)
	if err != nil {
		http.Error(w, "load meta: "+err.Error(), http.StatusNotFound)
		return
	}
	// 检查所有分片
	for i := int64(0); i < m.TotalChunks; i++ {
		pp := filepath.Join(uploadDir(fileID), chunkName(i)+".part")
		fi, err := os.Stat(pp)
		if err != nil {
			http.Error(w, fmt.Sprintf("missing chunk %d", i), http.StatusBadRequest)
			return
		}
		if fi.Size() != chunkSizeForIndex(m, i) {
			http.Error(w, fmt.Sprintf("bad chunk size %d", i), http.StatusBadRequest)
			return
		}
	}

	// 合并
	dstPath := filepath.Join(dataDir, "complete", fmt.Sprintf("%s_%s", m.FileID, m.Filename))
	tmpPath := dstPath + ".tmp"
	out, err := os.Create(tmpPath)
	if err != nil {
		http.Error(w, "create dst: "+err.Error(), http.StatusInternalServerError)
		return
	}
	h := sha256.New()
	total := int64(0)
	for i := int64(0); i < m.TotalChunks; i++ {
		pp := filepath.Join(uploadDir(fileID), chunkName(i)+".part")
		in, err := os.Open(pp)
		if err != nil {
			out.Close()
			_ = os.Remove(tmpPath)
			http.Error(w, "open chunk: "+err.Error(), http.StatusInternalServerError)
			return
		}
		n, err := io.Copy(io.MultiWriter(out, h), in)
		in.Close()
		if err != nil {
			out.Close()
			_ = os.Remove(tmpPath)
			http.Error(w, "copy: "+err.Error(), http.StatusInternalServerError)
			return
		}
		total += n
	}
	if err := out.Sync(); err != nil {
		out.Close()
		_ = os.Remove(tmpPath)
		http.Error(w, "sync: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpPath)
		http.Error(w, "close dst: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if total != m.Size {
		_ = os.Remove(tmpPath)
		http.Error(w, "size mismatch after merge", http.StatusInternalServerError)
		return
	}
	mergedSha := hex.EncodeToString(h.Sum(nil))
	if m.Sha256Total != "" && !strings.EqualFold(m.Sha256Total, mergedSha) {
		_ = os.Remove(tmpPath)
		http.Error(w, "final sha256 mismatch", http.StatusBadRequest)
		return
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		http.Error(w, "final rename: "+err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{
		"saved_path":   dstPath,
		"size":         total,
		"sha256":       mergedSha,
		"total_chunks": m.TotalChunks,
	})
}

// ===== 工具函数 =====

func uploadDir(fileID string) string { return filepath.Join(dataDir, "uploads", fileID) }
func chunkName(i int64) string       { return fmt.Sprintf("chunk_%06d", i) }
func exists(p string) bool           { _, err := os.Stat(p); return err == nil }

func chunkSizeForIndex(m *Meta, idx int64) int64 {
	if idx < m.TotalChunks-1 {
		return m.ChunkSize
	}
	rem := m.Size % m.ChunkSize
	if rem == 0 {
		return m.ChunkSize
	}
	return rem
}

func scanReceived(fileID string, totalChunks, chunkSize, totalSize int64) []int64 {
	base := uploadDir(fileID)
	arr := make([]int64, 0, totalChunks)
	for i := int64(0); i < totalChunks; i++ {
		pp := filepath.Join(base, chunkName(i)+".part")
		if fi, err := os.Stat(pp); err == nil {
			exp := chunkSize
			if i == totalChunks-1 {
				if rem := totalSize % chunkSize; rem != 0 {
					exp = rem
				}
			}
			if fi.Size() == exp {
				arr = append(arr, i)
			}
		}
	}
	sort.Slice(arr, func(i, j int) bool { return arr[i] < arr[j] })
	return arr
}

func receivedMapContains(list []int64, v int64) bool {
	i := sort.Search(len(list), func(i int) bool { return list[i] >= v })
	return i < len(list) && list[i] == v
}

func genFileID(name string, size, chunk int64) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%d|%d", name, size, chunk, time.Now().UnixNano())))
	return hex.EncodeToString(sum[:8])
}

func saveMeta(path string, m *Meta) error {
	b, _ := json.MarshalIndent(m, "", "  ")
	return os.WriteFile(path, b, 0o644)
}
func loadMeta(path string) (*Meta, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Meta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ") // 美化输出，可选
	if err := enc.Encode(v); err != nil {
		http.Error(w, "encode json: "+err.Error(), http.StatusInternalServerError)
	}
}

func getLock(fileID string) *sync.Mutex {
	actual, _ := mutexes.LoadOrStore(fileID, &sync.Mutex{})
	return actual.(*sync.Mutex)
}
func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

package honeypot

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
)

const (
	eventsDirName = "events"
	bodiesDirName = "bodies"
)

var requestSeq atomic.Uint64

type Logger struct {
	baseDir string
	mu      sync.Mutex
}

type Event struct {
	ID              string              `json:"id"`
	Timestamp       string              `json:"timestamp"`
	DurationMS      int64               `json:"duration_ms"`
	RemoteAddr      string              `json:"remote_addr"`
	ClientIP        string              `json:"client_ip"`
	XForwardedFor   string              `json:"x_forwarded_for,omitempty"`
	Host            string              `json:"host"`
	Method          string              `json:"method"`
	Path            string              `json:"path"`
	RawQuery        string              `json:"raw_query,omitempty"`
	URL             string              `json:"url"`
	Proto           string              `json:"proto"`
	RequestHeaders  map[string][]string `json:"request_headers,omitempty"`
	RequestBody     bodyRecord          `json:"request_body"`
	StatusCode      int                 `json:"status_code"`
	ResponseHeaders map[string][]string `json:"response_headers,omitempty"`
	ResponseBody    bodyRecord          `json:"response_body"`
}

type bodyRecord struct {
	Path   string `json:"path,omitempty"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256,omitempty"`
}

type captureFile struct {
	baseDir string
	id      string
	kind    string
	file    *os.File
	path    string
	hash    hashWriter
	bytes   int64
}

type hashWriter interface {
	io.Writer
	Sum([]byte) []byte
}

type teeReadCloser struct {
	io.Reader
	closer io.Closer
}

type responseCaptureWriter struct {
	gin.ResponseWriter
	capture *captureFile
	status  int
}

func DefaultDir(configFilePath string) string {
	if strings.TrimSpace(configFilePath) == "" {
		return "honeypot"
	}
	dir := filepath.Dir(configFilePath)
	if dir == "." || strings.TrimSpace(dir) == "" {
		return "honeypot"
	}
	return filepath.Join(dir, "honeypot")
}

func NewLogger(baseDir string) *Logger {
	baseDir = strings.TrimSpace(baseDir)
	if baseDir == "" {
		baseDir = "honeypot"
	}
	return &Logger{baseDir: baseDir}
}

func Middleware(baseDir string) gin.HandlerFunc {
	return NewLogger(baseDir).Middleware()
}

func (l *Logger) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if l == nil || c == nil || c.Request == nil {
			c.Next()
			return
		}

		start := time.Now()
		id := newRequestID(start)

		reqCapture := newCaptureFile(l.baseDir, id, "request")
		if c.Request.Body != nil && c.Request.Body != http.NoBody {
			original := c.Request.Body
			c.Request.Body = &teeReadCloser{
				Reader: io.TeeReader(original, reqCapture),
				closer: original,
			}
		}

		respCapture := newCaptureFile(l.baseDir, id, "response")
		c.Writer = &responseCaptureWriter{
			ResponseWriter: c.Writer,
			capture:        respCapture,
		}

		c.Next()

		if c.Request.Body != nil {
			_ = c.Request.Body.Close()
		}
		reqBody := reqCapture.closeRecord()
		respBody := respCapture.closeRecord()

		status := c.Writer.Status()
		if status == 0 {
			if w, ok := c.Writer.(*responseCaptureWriter); ok && w.status != 0 {
				status = w.status
			} else {
				status = http.StatusOK
			}
		}

		ev := Event{
			ID:              id,
			Timestamp:       start.UTC().Format(time.RFC3339Nano),
			DurationMS:      time.Since(start).Milliseconds(),
			RemoteAddr:      c.Request.RemoteAddr,
			ClientIP:        c.ClientIP(),
			XForwardedFor:   c.Request.Header.Get("X-Forwarded-For"),
			Host:            c.Request.Host,
			Method:          c.Request.Method,
			Path:            c.Request.URL.Path,
			RawQuery:        c.Request.URL.RawQuery,
			URL:             c.Request.URL.RequestURI(),
			Proto:           c.Request.Proto,
			RequestHeaders:  cloneHeader(c.Request.Header),
			RequestBody:     reqBody,
			StatusCode:      status,
			ResponseHeaders: cloneHeader(c.Writer.Header()),
			ResponseBody:    respBody,
		}
		if err := l.writeEvent(ev, start); err != nil {
			log.WithError(err).Debug("honeypot: failed to write event")
		}
	}
}

func newRequestID(t time.Time) string {
	seq := requestSeq.Add(1)
	return fmt.Sprintf("%s-%06d", t.UTC().Format("20060102T150405.000000000Z"), seq)
}

func newCaptureFile(baseDir, id, kind string) *captureFile {
	return &captureFile{
		baseDir: baseDir,
		id:      id,
		kind:    kind,
		hash:    sha256.New(),
	}
}

func (f *captureFile) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := f.ensureOpen(); err != nil {
		return len(p), nil
	}
	n, err := f.file.Write(p)
	if n > 0 {
		_, _ = f.hash.Write(p[:n])
		f.bytes += int64(n)
	}
	if err != nil {
		log.WithError(err).Debug("honeypot: failed to write body capture")
		return len(p), nil
	}
	return n, nil
}

func (f *captureFile) ensureOpen() error {
	if f.file != nil {
		return nil
	}
	dir := filepath.Join(f.baseDir, bodiesDirName, f.id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, f.kind+".bin")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	f.file = file
	f.path = path
	return nil
}

func (f *captureFile) closeRecord() bodyRecord {
	if f == nil {
		return bodyRecord{}
	}
	if f.file != nil {
		if err := f.file.Close(); err != nil {
			log.WithError(err).Debug("honeypot: failed to close body capture")
		}
		f.file = nil
	}
	rec := bodyRecord{Bytes: f.bytes}
	if f.bytes > 0 {
		rec.Path = f.path
		rec.SHA256 = hex.EncodeToString(f.hash.Sum(nil))
	}
	return rec
}

func (r *teeReadCloser) Close() error {
	if r == nil || r.closer == nil {
		return nil
	}
	return r.closer.Close()
}

func (w *responseCaptureWriter) WriteHeader(statusCode int) {
	w.status = statusCode
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *responseCaptureWriter) Write(data []byte) (int, error) {
	n, err := w.ResponseWriter.Write(data)
	if n > 0 && w.capture != nil {
		_, _ = w.capture.Write(data[:n])
	}
	return n, err
}

func (w *responseCaptureWriter) WriteString(s string) (int, error) {
	n, err := w.ResponseWriter.WriteString(s)
	if n > 0 && w.capture != nil {
		_, _ = w.capture.Write([]byte(s[:n]))
	}
	return n, err
}

func (l *Logger) writeEvent(ev Event, t time.Time) error {
	if l == nil {
		return nil
	}
	dir := filepath.Join(l.baseDir, eventsDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, "events-"+t.UTC().Format("20060102")+".jsonl")
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if errClose := file.Close(); errClose != nil {
			log.WithError(errClose).Debug("honeypot: failed to close event log")
		}
	}()
	if _, err = file.Write(append(raw, '\n')); err != nil {
		return err
	}
	return nil
}

func cloneHeader(headers http.Header) map[string][]string {
	if len(headers) == 0 {
		return nil
	}
	out := make(map[string][]string, len(headers))
	for key, values := range headers {
		if key == "" {
			continue
		}
		copied := make([]string, len(values))
		copy(copied, values)
		out[key] = copied
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

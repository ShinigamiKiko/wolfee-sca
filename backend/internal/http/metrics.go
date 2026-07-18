package httphandler

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var httpBuckets = []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60}

type httpKey struct {
	method, path, code string
}

type histogram struct {
	count   uint64
	sumNs   uint64
	buckets []uint64
}

type metricsState struct {
	mu                 sync.RWMutex
	httpCounts         map[httpKey]uint64
	httpDurations      map[httpKey]*histogram
	imageScansUploaded atomic.Uint64
	imageVulnsObserved atomic.Uint64
	jobsResetAtStartup atomic.Uint64
}

var metrics = &metricsState{
	httpCounts:    map[httpKey]uint64{},
	httpDurations: map[httpKey]*histogram{},
}

func recordHTTP(method, path string, code int, dur time.Duration) {
	k := httpKey{method, path, fmt.Sprintf("%d", code)}
	metrics.mu.Lock()
	defer metrics.mu.Unlock()

	metrics.httpCounts[k]++

	h, ok := metrics.httpDurations[k]
	if !ok {
		h = &histogram{buckets: make([]uint64, len(httpBuckets)+1)}
		metrics.httpDurations[k] = h
	}
	h.count++
	h.sumNs += uint64(dur.Nanoseconds())
	d := dur.Seconds()
	for i, b := range httpBuckets {
		if d <= b {
			h.buckets[i]++
		}
	}
	h.buckets[len(httpBuckets)]++
}

func RecordImageScanUploaded(vulnCount int) {
	metrics.imageScansUploaded.Add(1)
	if vulnCount > 0 {
		metrics.imageVulnsObserved.Add(uint64(vulnCount))
	}
}

func RecordJobsResetAtStartup(n int) {
	if n > 0 {
		metrics.jobsResetAtStartup.Add(uint64(n))
	}
}

func (h *Handler) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	var sb strings.Builder

	metrics.mu.RLock()
	defer metrics.mu.RUnlock()

	sb.WriteString("# HELP wolfee_http_requests_total HTTP requests handled by the server.\n")
	sb.WriteString("# TYPE wolfee_http_requests_total counter\n")
	keys := make([]httpKey, 0, len(metrics.httpCounts))
	for k := range metrics.httpCounts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].path != keys[j].path {
			return keys[i].path < keys[j].path
		}
		if keys[i].method != keys[j].method {
			return keys[i].method < keys[j].method
		}
		return keys[i].code < keys[j].code
	})
	for _, k := range keys {
		fmt.Fprintf(&sb, "wolfee_http_requests_total{method=%q,path=%q,code=%q} %d\n",
			k.method, k.path, k.code, metrics.httpCounts[k])
	}

	sb.WriteString("# HELP wolfee_http_request_duration_seconds Request duration histogram.\n")
	sb.WriteString("# TYPE wolfee_http_request_duration_seconds histogram\n")
	for _, k := range keys {
		hg, ok := metrics.httpDurations[k]
		if !ok {
			continue
		}
		labels := fmt.Sprintf("method=%q,path=%q,code=%q", k.method, k.path, k.code)
		for i, b := range httpBuckets {
			fmt.Fprintf(&sb, "wolfee_http_request_duration_seconds_bucket{%s,le=\"%g\"} %d\n", labels, b, hg.buckets[i])
		}
		fmt.Fprintf(&sb, "wolfee_http_request_duration_seconds_bucket{%s,le=\"+Inf\"} %d\n", labels, hg.buckets[len(httpBuckets)])
		fmt.Fprintf(&sb, "wolfee_http_request_duration_seconds_sum{%s} %f\n", labels, float64(hg.sumNs)/1e9)
		fmt.Fprintf(&sb, "wolfee_http_request_duration_seconds_count{%s} %d\n", labels, hg.count)
	}

	sb.WriteString("# HELP wolfee_image_scans_uploaded_total Image scans accepted via API.\n")
	sb.WriteString("# TYPE wolfee_image_scans_uploaded_total counter\n")
	fmt.Fprintf(&sb, "wolfee_image_scans_uploaded_total %d\n", metrics.imageScansUploaded.Load())

	sb.WriteString("# HELP wolfee_image_scans_vulns_observed_total Vulnerabilities counted across all uploaded image scans.\n")
	sb.WriteString("# TYPE wolfee_image_scans_vulns_observed_total counter\n")
	fmt.Fprintf(&sb, "wolfee_image_scans_vulns_observed_total %d\n", metrics.imageVulnsObserved.Load())

	sb.WriteString("# HELP wolfee_jobs_reset_at_startup_total PROCESSING jobs that were reset to PENDING at startup.\n")
	sb.WriteString("# TYPE wolfee_jobs_reset_at_startup_total counter\n")
	fmt.Fprintf(&sb, "wolfee_jobs_reset_at_startup_total %d\n", metrics.jobsResetAtStartup.Load())

	_, _ = w.Write([]byte(sb.String()))
}

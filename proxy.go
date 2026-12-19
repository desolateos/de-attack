// proxy.go
package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

var proxySources = []string{
	"https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=5000&country=all&ssl=all&anonymity=all",
	"https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
	"https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
	"https://www.proxy-list.download/api/v1/get?type=http",
}

type ProxyEntry struct {
	Addr    string
	URL     *url.URL
	Latency time.Duration
}

func insecureTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}

func fetchProxyList(ctx context.Context) []string {
	var mu sync.Mutex
	seen := map[string]struct{}{}
	var out []string
	var wg sync.WaitGroup

	client := &http.Client{Timeout: 4 * time.Second}
	for _, src := range proxySources {
		wg.Add(1)
		go func(u string) {
			defer wg.Done()
			req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
			if err != nil {
				return
			}
			req.Header.Set("User-Agent", "DE-Attack/1.0")
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
			if err != nil {
				return
			}
			for _, line := range strings.Split(string(body), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, ":") {
					continue
				}
				mu.Lock()
				if _, ok := seen[line]; !ok {
					seen[line] = struct{}{}
					out = append(out, line)
				}
				mu.Unlock()
			}
		}(src)
	}
	wg.Wait()
	return out
}

func checkProxy(ctx context.Context, addr string) (*ProxyEntry, bool) {
	d := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, false
	}
	conn.Close()

	pu, err := url.Parse("http://" + addr)
	if err != nil {
		return nil, false
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyURL(pu),
		TLSClientConfig:       insecureTLS(),
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: 3 * time.Second,
	}
	client := &http.Client{Transport: tr, Timeout: 4 * time.Second}
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, "GET", "http://example.com/", nil)
	if err != nil {
		return nil, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return &ProxyEntry{Addr: addr, URL: pu, Latency: time.Since(start)}, true
}

func collectFastProxies(ctx context.Context, limit int) []*ProxyEntry {
	raw := fetchProxyList(ctx)
	if len(raw) == 0 {
		return nil
	}
	var mu sync.Mutex
	var alive []*ProxyEntry
	sem := make(chan struct{}, 200)
	var wg sync.WaitGroup

	for _, addr := range raw {
		wg.Add(1)
		sem <- struct{}{}
		go func(a string) {
			defer wg.Done()
			defer func() { <-sem }()
			if e, ok := checkProxy(ctx, a); ok {
				mu.Lock()
				alive = append(alive, e)
				mu.Unlock()
			}
		}(addr)
	}
	wg.Wait()

	sort.Slice(alive, func(i, j int) bool {
		return alive[i].Latency < alive[j].Latency
	})
	if limit > 0 && len(alive) > limit {
		alive = alive[:limit]
	}
	return alive
}
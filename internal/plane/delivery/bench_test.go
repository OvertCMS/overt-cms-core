package delivery

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func BenchmarkCacheKeyForRequest_NoQuery(b *testing.B) {
	req := httptest.NewRequest(http.MethodGet, "/delivery/v1/collections/posts/hello-world", nil)
	b.ReportAllocs()
	var key string
	for b.Loop() {
		key, _ = cacheKeyForRequest("default", req, entryQueryCacheSpec, false)
	}
	_ = key
}

func BenchmarkCacheKeyForRequest_CollectionQuery(b *testing.B) {
	req := httptest.NewRequest(http.MethodGet, "/delivery/v1/collections/posts?locale=en&limit=20&sort=-publishedAt&filter[category]=news&utm_source=ignored&expand=author", nil)
	b.ReportAllocs()
	var key string
	for b.Loop() {
		key, _ = cacheKeyForRequest("default", req, collectionQueryCacheSpec, false)
	}
	_ = key
}

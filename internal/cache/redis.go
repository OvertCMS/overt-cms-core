package cache

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

var (
	// ErrRedisNil indicates a Redis nil response (key not found).
	ErrRedisNil = redis.Nil
	// ErrRedisClosed indicates the RedisClient has been closed.
	ErrRedisClosed = redis.ErrClosed
)

const (
	defaultRedisTimeout     = 3 * time.Second
	defaultRedisPoolSize    = 32
	defaultRedisMaxIdle     = 8
	defaultRedisMaxIdleTime = 60 * time.Second
	defaultRedisMaxRetries  = 2
)

// ParseRedisURL parses a single redis:// or rediss:// URL, or a comma-separated list of
// Redis Cluster URLs/addresses (e.g. "redis://user:pass@node1:6379,node2:6379" or
// "rediss://node1:6379,rediss://node2:6379"), into validated go-redis UniversalOptions.
func ParseRedisURL(raw string) (*redis.UniversalOptions, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("redis url must not be empty")
	}
	if strings.ContainsAny(raw, " \t\r\n") {
		return nil, errors.New("redis url must not contain whitespace")
	}

	parts := strings.Split(raw, ",")
	if len(parts) == 1 {
		if err := validateRedisURLPart(parts[0]); err != nil {
			return nil, err
		}
		parsed, err := redis.ParseURL(parts[0])
		if err != nil {
			return nil, fmt.Errorf("parse redis url: %w", err)
		}
		return buildUniversalOptions([]string{parsed.Addr}, parsed), nil
	}

	// Multi-node cluster configuration: first entry must be a full redis:// or rediss:// URL.
	if err := validateRedisURLPart(parts[0]); err != nil {
		return nil, err
	}
	firstParsed, err := redis.ParseURL(parts[0])
	if err != nil {
		return nil, fmt.Errorf("parse redis url: %w", err)
	}
	firstURL, _ := url.Parse(parts[0])
	firstScheme := firstURL.Scheme

	addrs := make([]string, 0, len(parts))
	addrs = append(addrs, firstParsed.Addr)
	for _, p := range parts[1:] {
		if p == "" {
			return nil, errors.New("redis cluster url contains empty address")
		}
		if strings.Contains(p, "://") {
			if err := validateRedisURLPart(p); err != nil {
				return nil, err
			}
			u, err := url.Parse(p)
			if err != nil {
				return nil, fmt.Errorf("parse redis cluster url: %w", err)
			}
			if u.Scheme != firstScheme {
				return nil, fmt.Errorf("mixed schemes in redis cluster url (%q vs %q)", firstScheme, u.Scheme)
			}
			nodeOpts, err := redis.ParseURL(p)
			if err != nil {
				return nil, fmt.Errorf("parse redis cluster url: %w", err)
			}
			addrs = append(addrs, nodeOpts.Addr)
			continue
		}
		addr, err := parseHostPortAddr(p)
		if err != nil {
			return nil, err
		}
		addrs = append(addrs, addr)
	}

	return buildUniversalOptions(addrs, firstParsed), nil
}

func validateRedisURLPart(raw string) error {
	if raw == "" {
		return errors.New("redis url must not be empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("parse redis url: %w", err)
	}
	if u.Scheme != "redis" && u.Scheme != "rediss" {
		return fmt.Errorf("unsupported redis scheme %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("redis url missing host")
	}
	if port := u.Port(); port != "" {
		portNum, pErr := strconv.Atoi(port)
		if pErr != nil || portNum < 1 || portNum > 65535 {
			return fmt.Errorf("invalid redis port %q", port)
		}
	}
	trimmedPath := strings.TrimPrefix(strings.TrimSpace(u.Path), "/")
	if trimmedPath != "" {
		if strings.Contains(trimmedPath, "/") {
			return fmt.Errorf("invalid redis db index %q", trimmedPath)
		}
		parsedDB, dbErr := strconv.Atoi(trimmedPath)
		if dbErr != nil || parsedDB < 0 {
			return fmt.Errorf("invalid redis db index %q", trimmedPath)
		}
	}
	return nil
}

func parseHostPortAddr(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("redis cluster address must not be empty")
	}
	var host, port string
	switch {
	case strings.HasPrefix(raw, "["):
		if strings.HasSuffix(raw, "]") {
			host = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
			port = "6379"
		} else {
			var err error
			host, port, err = net.SplitHostPort(raw)
			if err != nil {
				return "", fmt.Errorf("invalid redis address %q: %w", raw, err)
			}
		}
	case strings.Contains(raw, ":"):
		var err error
		host, port, err = net.SplitHostPort(raw)
		if err != nil {
			return "", fmt.Errorf("invalid redis address %q: %w", raw, err)
		}
	default:
		host = raw
		port = "6379"
	}
	if host == "" {
		return "", fmt.Errorf("redis address %q missing host", raw)
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", fmt.Errorf("invalid redis port %q", port)
	}
	return net.JoinHostPort(host, port), nil
}

func buildUniversalOptions(addrs []string, base *redis.Options) *redis.UniversalOptions {
	uopts := &redis.UniversalOptions{
		Addrs:                 addrs,
		DB:                    base.DB,
		Username:              base.Username,
		Password:              base.Password,
		Protocol:              2,
		DisableIdentity:       true,
		ContextTimeoutEnabled: true,
		DialTimeout:           defaultRedisTimeout,
		ReadTimeout:           defaultRedisTimeout,
		WriteTimeout:          defaultRedisTimeout,
		PoolSize:              defaultRedisPoolSize,
		MaxIdleConns:          defaultRedisMaxIdle,
		ConnMaxIdleTime:       defaultRedisMaxIdleTime,
		MaxRetries:            defaultRedisMaxRetries,
	}
	if base.DialTimeout > 0 {
		uopts.DialTimeout = base.DialTimeout
	}
	if base.ReadTimeout > 0 {
		uopts.ReadTimeout = base.ReadTimeout
	}
	if base.WriteTimeout > 0 {
		uopts.WriteTimeout = base.WriteTimeout
	}
	if base.TLSConfig != nil {
		tlsCfg := base.TLSConfig.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
		if len(addrs) > 1 {
			// In cluster mode, individual nodes may have distinct hostnames;
			// clear single-host ServerName so each node verifies its own address.
			tlsCfg.ServerName = ""
		}
		uopts.TLSConfig = tlsCfg
	}
	if len(addrs) > 1 {
		// Redis Cluster only supports database 0.
		uopts.DB = 0
	}
	return uopts
}

// RedisClient is a thin lifecycle wrapper around go-redis UniversalClient supporting
// single-node Redis/Valkey, TLS (rediss://), and Redis Cluster deployments.
type RedisClient struct {
	client    redis.UniversalClient
	closeOnce sync.Once
	closeErr  error
}

// NewRedisClient constructs a RedisClient from a redis:// or rediss:// URL
// (or comma-separated cluster addresses).
func NewRedisClient(rawURL string) (*RedisClient, error) {
	opts, err := ParseRedisURL(rawURL)
	if err != nil {
		return nil, err
	}
	return &RedisClient{
		client: redis.NewUniversalClient(opts),
	}, nil
}

// NewRedisClientFromUniversal wraps an existing redis.UniversalClient (primarily for tests).
func NewRedisClientFromUniversal(client redis.UniversalClient) *RedisClient {
	return &RedisClient{client: client}
}

// Universal returns the underlying redis.UniversalClient.
func (c *RedisClient) Universal() redis.UniversalClient {
	if c == nil {
		return nil
	}
	return c.client
}

// Ping verifies live connectivity to Redis/Valkey.
func (c *RedisClient) Ping(ctx context.Context) error {
	if c == nil || c.client == nil {
		return ErrRedisClosed
	}
	err := c.client.Ping(ctx).Err()
	if err == nil {
		return nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		if !errors.Is(err, ctxErr) {
			return fmt.Errorf("%w: %w", ctxErr, err)
		}
		return err
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
			return fmt.Errorf("%w: %w", context.DeadlineExceeded, err)
		}
	}
	return err
}

// Close closes the underlying Redis client pool. It is safe to call multiple times.
func (c *RedisClient) Close() error {
	if c == nil || c.client == nil {
		return nil
	}
	c.closeOnce.Do(func() {
		c.closeErr = c.client.Close()
	})
	return c.closeErr
}

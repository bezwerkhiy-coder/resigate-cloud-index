package engine

import (
	"context"
	"net"
	"runtime"
	"sync"
	"time"
)

var androidDNSOnce sync.Once

// initAndroidDNS installs a resilient Go default resolver on Android where /etc/resolv.conf
// does not exist (preventing Go from falling back to unreachable 127.0.0.1:53 on mobile carriers).
func initAndroidDNS() {
	androidDNSOnce.Do(func() {
		if runtime.GOOS != "android" {
			return
		}
		servers := []string{
			"1.1.1.1:53",
			"8.8.8.8:53",
			"77.88.8.8:53",
			"9.9.9.9:53",
		}
		net.DefaultResolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: 3 * time.Second}
				var lastErr error
				for _, srv := range servers {
					c, err := d.DialContext(ctx, "udp", srv)
					if err == nil {
						return c, nil
					}
					lastErr = err
				}
				// Fallback to TCP DNS on port 53 if mobile operator throttles UDP/53.
				for _, srv := range servers[:2] {
					c, err := d.DialContext(ctx, "tcp", srv)
					if err == nil {
						return c, nil
					}
					lastErr = err
				}
				return nil, lastErr
			},
		}
	})
}
